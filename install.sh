#!/bin/bash

red='\033[0;31m'
green='\033[0;32m'
blue='\033[0;34m'
yellow='\033[0;33m'
plain='\033[0m'

cur_dir=$(pwd)

xui_folder="${XUI_MAIN_FOLDER:=/usr/local/x-ui}"
xui_service="${XUI_SERVICE:=/etc/systemd/system}"

# check root
[[ $EUID -ne 0 ]] && echo -e "${red}致命错误：${plain} 请使用 root 权限运行此脚本 \n " && exit 1

# Check OS and set release variable
if [[ -f /etc/os-release ]]; then
    source /etc/os-release
    release=$ID
elif [[ -f /usr/lib/os-release ]]; then
    source /usr/lib/os-release
    release=$ID
else
    echo "无法检测操作系统，请联系作者！" >&2
    exit 1
fi
echo "操作系统发行版为： $release"

# Verify a downloaded release tarball's SHA256 before it is extracted as
# root. The release publishes a "<tarball>.sha256" sidecar next to each
# asset; fetch it from the same release and check the tarball against it,
# aborting on mismatch. An operator-supplied XUI_TARBALL_SHA256 takes
# precedence over the sidecar (pinning a hash obtained out of band is the
# stronger check: a sidecar from the same release cannot detect a fully
# compromised release, only a corrupted or swapped tarball).
#
# Releases published before sidecars existed have no .sha256 file; when it
# cannot be fetched the script warns and continues so installing an old
# version still works, instead of inventing a hash.
verify_tarball_sha256() {
    local file="$1"
    local url="${2:-}"
    local expected=""
    if [ -n "${XUI_TARBALL_SHA256:-}" ]; then
        expected="${XUI_TARBALL_SHA256}"
    elif [ -n "${url}" ]; then
        local tmp_sum
        tmp_sum=$(mktemp) || tmp_sum=""
        if [ -n "${tmp_sum}" ] && curl -4fsSL --max-time 30 -o "${tmp_sum}" "${url}.sha256" 2> /dev/null; then
            expected=$(awk 'NR==1 {print $1}' "${tmp_sum}")
        fi
        [ -n "${tmp_sum}" ] && rm -f "${tmp_sum}"
        if [[ ! "${expected}" =~ ^[0-9a-fA-F]{64}$ ]]; then
            echo -e "${yellow}警告：此发行版没有 SHA256 校验文件（或无法获取），跳过压缩包校验。可设置 XUI_TARBALL_SHA256 固定预期的哈希值。${plain}"
            return 0
        fi
    else
        echo -e "${yellow}警告：未提供 XUI_TARBALL_SHA256，跳过压缩包校验。${plain}"
        return 0
    fi
    echo "${expected}  ${file}" | sha256sum -c - || {
        echo -e "${red}${file} 的 SHA256 校验失败，正在中止。${plain}"
        exit 1
    }
    echo -e "${green}${file} 的 SHA256 校验通过。${plain}"
}

# Install acme.sh from the latest GitHub release tarball instead of
# `curl https://get.acme.sh | sh` (audit M-4): the archive is
# downloaded to a file over HTTPS first, then the extracted
# acme.sh --install performs the same ~/.acme.sh + cron setup that
# get.acme.sh performed. Follows the latest release automatically;
# nothing is pinned to a version that would need manual bumps.
install_acme_from_github() {
    local tag tmpdir rc
    # Resolve via the releases/latest redirect instead of the API:
    # unauthenticated API calls are rate-limited per IP and a limit
    # hit must not block certificate setup.
    tag=$(curl -fsSLI --max-time 30 -o /dev/null -w '%{url_effective}' "https://github.com/acmesh-official/acme.sh/releases/latest" | sed -E 's|.*/tag/||')
    if [[ ! "$tag" =~ ^[0-9A-Za-z._-]+$ ]]; then
        echo -e "${red}无法获取 acme.sh 最新发行版标签。${plain}"
        return 1
    fi
    tmpdir=$(mktemp -d) || return 1
    if ! curl -fsSL --max-time 120 -o "${tmpdir}/acme.tar.gz" "https://github.com/acmesh-official/acme.sh/archive/refs/tags/${tag}.tar.gz"; then
        echo -e "${red}从 GitHub 下载 acme.sh ${tag} 失败。${plain}"
        rm -rf "${tmpdir}"
        return 1
    fi
    if ! tar -xzf "${tmpdir}/acme.tar.gz" -C "${tmpdir}"; then
        echo -e "${red}解压 acme.sh ${tag} 压缩包失败。${plain}"
        rm -rf "${tmpdir}"
        return 1
    fi
    (cd "${tmpdir}/acme.sh-${tag}" && ./acme.sh --install)
    rc=$?
    rm -rf "${tmpdir}"
    return ${rc}
}

# Guard for the recursive deletes below (audit L-24): xui_folder
# comes from the XUI_MAIN_FOLDER environment variable, so refuse to
# rm -rf anything that is not a plausible install directory - an
# absolute path with at least two components and no ".." - instead
# of trusting the environment blindly.
check_xui_folder_safe() {
    if [[ ! "${xui_folder}" =~ ^/[^/]+(/[^/]+)+$ ]] || [[ "${xui_folder}" == *".."* ]]; then
        echo -e "${red}拒绝在可疑的 XUI_MAIN_FOLDER 上操作： ${xui_folder}${plain}"
        exit 1
    fi
}

arch() {
    case "$(uname -m)" in
        x86_64 | x64 | amd64) echo 'amd64' ;;
        i*86 | x86) echo '386' ;;
        armv8* | armv8 | arm64 | aarch64) echo 'arm64' ;;
        armv7* | armv7 | arm) echo 'armv7' ;;
        armv6* | armv6) echo 'armv6' ;;
        armv5* | armv5) echo 'armv5' ;;
        s390x) echo 's390x' ;;
        *) echo -e "${green}不支持的 CPU 架构！ ${plain}" && rm -f install.sh && exit 1 ;;
    esac
}

echo "架构：$(arch)"

# Simple helpers
is_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && return 0 || return 1
}
is_ipv6() {
    [[ "$1" =~ : ]] && return 0 || return 1
}
is_ip() {
    is_ipv4 "$1" || is_ipv6 "$1"
}
is_domain() {
    [[ "$1" =~ ^([A-Za-z0-9](-*[A-Za-z0-9])*\.)+(xn--[a-z0-9]{2,}|[A-Za-z]{2,})$ ]] && return 0 || return 1
}

# Port helpers
is_port_in_use() {
    local port="$1"
    if command -v ss > /dev/null 2>&1; then
        ss -ltn 2> /dev/null | awk -v p=":${port}$" '$4 ~ p {exit 0} END {exit 1}'
        return
    fi
    if command -v netstat > /dev/null 2>&1; then
        netstat -lnt 2> /dev/null | awk -v p=":${port} " '$4 ~ p {exit 0} END {exit 1}'
        return
    fi
    if command -v lsof > /dev/null 2>&1; then
        lsof -nP -iTCP:${port} -sTCP:LISTEN > /dev/null 2>&1 && return 0
    fi
    return 1
}

install_base() {
    case "${release}" in
        ubuntu | debian | armbian)
            apt-get update && apt-get install -y -q cron curl tar tzdata socat ca-certificates openssl
            ;;
        fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol)
            dnf -y update && dnf install -y -q cronie curl tar tzdata socat ca-certificates openssl
            ;;
        centos)
            if [[ "${VERSION_ID}" =~ ^7 ]]; then
                yum -y update && yum install -y cronie curl tar tzdata socat ca-certificates openssl
            else
                dnf -y update && dnf install -y -q cronie curl tar tzdata socat ca-certificates openssl
            fi
            ;;
        arch | manjaro | parch)
            pacman -Syu && pacman -Syu --noconfirm cronie curl tar tzdata socat ca-certificates openssl
            ;;
        opensuse-tumbleweed | opensuse-leap)
            zypper refresh && zypper -q install -y cron curl tar timezone socat ca-certificates openssl
            ;;
        alpine)
            apk update && apk add dcron curl tar tzdata socat ca-certificates openssl
            ;;
        *)
            apt-get update && apt-get install -y -q cron curl tar tzdata socat ca-certificates openssl
            ;;
    esac
}

gen_random_string() {
    local length="$1"
    openssl rand -base64 $((length * 2)) \
        | tr -dc 'a-zA-Z0-9' \
        | head -c "$length"
}

install_acme() {
    echo -e "${green}正在安装 acme.sh 以管理 SSL 证书...${plain}"
    cd ~ || return 1
    install_acme_from_github > /dev/null 2>&1
    if [ $? -ne 0 ]; then
        echo -e "${red}安装 acme.sh 失败${plain}"
        return 1
    else
        echo -e "${green}acme.sh 安装成功${plain}"
    fi
    return 0
}

setup_ssl_certificate() {
    local domain="$1"
    local server_ip="$2"
    local existing_port="$3"
    local existing_webBasePath="$4"

    echo -e "${green}正在设置 SSL 证书...${plain}"

    # Check if acme.sh is installed
    if ! command -v ~/.acme.sh/acme.sh &> /dev/null; then
        install_acme
        if [ $? -ne 0 ]; then
            echo -e "${yellow}安装 acme.sh 失败，跳过 SSL 设置${plain}"
            return 1
        fi
    fi

    # Create certificate directory
    local certPath="/root/cert/${domain}"
    mkdir -p "$certPath"

    # Issue certificate
    echo -e "${green}正在为 ${domain} 签发 SSL 证书...${plain}"
    echo -e "${yellow}注意：80 端口必须开放且可从互联网访问${plain}"

    ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force > /dev/null 2>&1
    ~/.acme.sh/acme.sh --issue -d ${domain} --listen-v6 --standalone --httpport 80 --force

    if [ $? -ne 0 ]; then
        echo -e "${yellow}为 ${domain} 签发证书失败${plain}"
        echo -e "${yellow}请确保 80 端口已开放，稍后运行 x-ui 重试${plain}"
        rm -rf ~/.acme.sh/${domain} 2> /dev/null
        rm -rf "$certPath" 2> /dev/null
        return 1
    fi

    # Install certificate
    ~/.acme.sh/acme.sh --installcert -d ${domain} \
        --key-file /root/cert/${domain}/privkey.pem \
        --fullchain-file /root/cert/${domain}/fullchain.pem \
        --reloadcmd "systemctl restart x-ui" > /dev/null 2>&1

    if [ $? -ne 0 ]; then
        echo -e "${yellow}安装证书失败${plain}"
        return 1
    fi

    # Enable auto-renew
    ~/.acme.sh/acme.sh --upgrade --auto-upgrade > /dev/null 2>&1
    # Secure permissions: private key readable only by owner
    chmod 600 $certPath/privkey.pem 2> /dev/null
    chmod 644 $certPath/fullchain.pem 2> /dev/null

    # Set certificate for panel
    local webCertFile="/root/cert/${domain}/fullchain.pem"
    local webKeyFile="/root/cert/${domain}/privkey.pem"

    if [[ -f "$webCertFile" && -f "$webKeyFile" ]]; then
        ${xui_folder}/x-ui cert -webCert "$webCertFile" -webCertKey "$webKeyFile" > /dev/null 2>&1
        echo -e "${green}SSL 证书安装并配置成功！${plain}"
        return 0
    else
        echo -e "${yellow}未找到证书文件${plain}"
        return 1
    fi
}

# Issue Let's Encrypt IP certificate with shortlived profile (~6 days validity)
# Requires acme.sh and port 80 open for HTTP-01 challenge
setup_ip_certificate() {
    local ipv4="$1"
    local ipv6="$2" # optional

    echo -e "${green}正在设置 Let's Encrypt IP 证书（shortlived 短期配置）...${plain}"
    echo -e "${yellow}注意：IP 证书有效期约 6 天，将自动续期。${plain}"
    echo -e "${yellow}默认监听端口为 80。如选择其他端口，请确保外部 80 端口转发到该端口。${plain}"

    # Check for acme.sh
    if ! command -v ~/.acme.sh/acme.sh &> /dev/null; then
        install_acme
        if [ $? -ne 0 ]; then
            echo -e "${red}安装 acme.sh 失败${plain}"
            return 1
        fi
    fi

    # Validate IP address
    if [[ -z "$ipv4" ]]; then
        echo -e "${red}必须提供 IPv4 地址${plain}"
        return 1
    fi

    if ! is_ipv4 "$ipv4"; then
        echo -e "${red}无效的 IPv4 地址： $ipv4${plain}"
        return 1
    fi

    # Create certificate directory
    local certDir="/root/cert/ip"
    mkdir -p "$certDir"

    # Build domain arguments
    local domain_args="-d ${ipv4}"
    if [[ -n "$ipv6" ]] && is_ipv6 "$ipv6"; then
        domain_args="${domain_args} -d ${ipv6}"
        echo -e "${green}包含 IPv6 地址： ${ipv6}${plain}"
    fi

    # Set reload command for auto-renewal (add || true so it doesn't fail during first install)
    local reloadCmd="systemctl restart x-ui 2>/dev/null || rc-service x-ui restart 2>/dev/null || true"

    # Choose port for HTTP-01 listener (default 80, prompt override)
    local WebPort=""
    read -rp "ACME HTTP-01 监听使用的端口（默认 80）：" WebPort
    WebPort="${WebPort:-80}"
    if ! [[ "${WebPort}" =~ ^[0-9]+$ ]] || ((WebPort < 1 || WebPort > 65535)); then
        echo -e "${red}提供的端口无效，回退到 80。${plain}"
        WebPort=80
    fi
    echo -e "${green}使用 ${WebPort} 端口进行 standalone 验证。${plain}"
    if [[ "${WebPort}" -ne 80 ]]; then
        echo -e "${yellow}提醒：Let's Encrypt 仍连接 80 端口；请将外部 80 端口转发到 ${WebPort}。${plain}"
    fi

    # Ensure chosen port is available
    while true; do
        if is_port_in_use "${WebPort}"; then
            echo -e "${yellow}${WebPort} 端口已被占用。${plain}"

            local alt_port=""
            read -rp "输入 acme.sh standalone 监听的其他端口（留空中止）：" alt_port
            alt_port="${alt_port// /}"
            if [[ -z "${alt_port}" ]]; then
                echo -e "${red}${WebPort} 端口被占用，无法继续。${plain}"
                return 1
            fi
            if ! [[ "${alt_port}" =~ ^[0-9]+$ ]] || ((alt_port < 1 || alt_port > 65535)); then
                echo -e "${red}提供的端口无效。${plain}"
                return 1
            fi
            WebPort="${alt_port}"
            continue
        else
            echo -e "${green}${WebPort} 端口空闲，可用于 standalone 验证。${plain}"
            break
        fi
    done

    # Issue certificate with shortlived profile
    echo -e "${green}正在为 ${ipv4} 签发 IP 证书...${plain}"
    ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force > /dev/null 2>&1

    ~/.acme.sh/acme.sh --issue \
        ${domain_args} \
        --standalone \
        --server letsencrypt \
        --certificate-profile shortlived \
        --days 6 \
        --httpport ${WebPort} \
        --force

    if [ $? -ne 0 ]; then
        echo -e "${red}签发 IP 证书失败${plain}"
        echo -e "${yellow}请确保 ${WebPort} 端口可访问（或已从外部 80 端口转发）${plain}"
        # Cleanup acme.sh data for both IPv4 and IPv6 if specified
        rm -rf ~/.acme.sh/${ipv4} 2> /dev/null
        [[ -n "$ipv6" ]] && rm -rf ~/.acme.sh/${ipv6} 2> /dev/null
        rm -rf ${certDir} 2> /dev/null
        return 1
    fi

    echo -e "${green}证书签发成功，正在安装...${plain}"

    # Install certificate
    # Note: acme.sh may report "Reload error" and exit non-zero if reloadcmd fails,
    # but the cert files are still installed. We check for files instead of exit code.
    ~/.acme.sh/acme.sh --installcert -d ${ipv4} \
        --key-file "${certDir}/privkey.pem" \
        --fullchain-file "${certDir}/fullchain.pem" \
        --reloadcmd "${reloadCmd}" 2>&1 || true

    # Verify certificate files exist (don't rely on exit code - reloadcmd failure causes non-zero)
    if [[ ! -f "${certDir}/fullchain.pem" || ! -f "${certDir}/privkey.pem" ]]; then
        echo -e "${red}安装后未找到证书文件${plain}"
        # Cleanup acme.sh data for both IPv4 and IPv6 if specified
        rm -rf ~/.acme.sh/${ipv4} 2> /dev/null
        [[ -n "$ipv6" ]] && rm -rf ~/.acme.sh/${ipv6} 2> /dev/null
        rm -rf ${certDir} 2> /dev/null
        return 1
    fi

    echo -e "${green}证书文件安装成功${plain}"

    # Enable auto-upgrade for acme.sh (ensures cron job runs)
    ~/.acme.sh/acme.sh --upgrade --auto-upgrade > /dev/null 2>&1

    # Secure permissions: private key readable only by owner
    chmod 600 ${certDir}/privkey.pem 2> /dev/null
    chmod 644 ${certDir}/fullchain.pem 2> /dev/null

    # Configure panel to use the certificate
    echo -e "${green}正在为面板设置证书路径...${plain}"
    ${xui_folder}/x-ui cert -webCert "${certDir}/fullchain.pem" -webCertKey "${certDir}/privkey.pem"

    if [ $? -ne 0 ]; then
        echo -e "${yellow}警告：无法自动设置证书路径${plain}"
        echo -e "${yellow}证书文件位于：${plain}"
        echo -e "  证书：${certDir}/fullchain.pem"
        echo -e "  私钥：${certDir}/privkey.pem"
    else
        echo -e "${green}证书路径配置成功${plain}"
    fi

    echo -e "${green}IP 证书安装并配置成功！${plain}"
    echo -e "${green}证书有效期约 6 天，将通过 acme.sh 定时任务自动续期。${plain}"
    echo -e "${yellow}acme.sh 将在到期前自动续期并重新加载 x-ui。${plain}"
    return 0
}

# Comprehensive manual SSL certificate issuance via acme.sh
ssl_cert_issue() {
    local existing_webBasePath=$(${xui_folder}/x-ui setting -show true | grep 'webBasePath:' | awk -F': ' '{print $2}' | tr -d '[:space:]' | sed 's#^/##')
    local existing_port=$(${xui_folder}/x-ui setting -show true | grep 'port:' | awk -F': ' '{print $2}' | tr -d '[:space:]')

    # check for acme.sh first
    if ! command -v ~/.acme.sh/acme.sh &> /dev/null; then
        echo "未找到 acme.sh，正在安装..."
        cd ~ || return 1
        install_acme_from_github
        if [ $? -ne 0 ]; then
            echo -e "${red}安装 acme.sh 失败${plain}"
            return 1
        else
            echo -e "${green}acme.sh 安装成功${plain}"
        fi
    fi

    # get the domain here, and we need to verify it
    local domain=""
    while true; do
        read -rp "请输入您的域名：" domain
        domain="${domain// /}" # Trim whitespace

        if [[ -z "$domain" ]]; then
            echo -e "${red}域名不能为空，请重试。${plain}"
            continue
        fi

        if ! is_domain "$domain"; then
            echo -e "${red}域名格式无效：${domain}。请输入有效的域名。${plain}"
            continue
        fi

        break
    done
    echo -e "${green}您的域名为：${domain}，正在检查...${plain}"
    SSL_ISSUED_DOMAIN="${domain}"

    # detect existing certificate and reuse it if present
    local cert_exists=0
    if ~/.acme.sh/acme.sh --list 2> /dev/null | awk '{print $1}' | grep -Fxq "${domain}"; then
        cert_exists=1
        local certInfo=$(~/.acme.sh/acme.sh --list 2> /dev/null | grep -F "${domain}")
        echo -e "${yellow}找到 ${domain} 的现有证书，将复用该证书。${plain}"
        [[ -n "${certInfo}" ]] && echo "$certInfo"
    else
        echo -e "${green}您的域名现在可以签发证书了...${plain}"
    fi

    # create a directory for the certificate
    certPath="/root/cert/${domain}"
    if [ ! -d "$certPath" ]; then
        mkdir -p "$certPath"
    else
        rm -rf "$certPath"
        mkdir -p "$certPath"
    fi

    # get the port number for the standalone server
    local WebPort=80
    read -rp "请选择要使用的端口（默认 80）：" WebPort
    if [[ ${WebPort} -gt 65535 || ${WebPort} -lt 1 ]]; then
        echo -e "${yellow}您输入的 ${WebPort} 无效，将使用默认端口 80。${plain}"
        WebPort=80
    fi
    echo -e "${green}将使用 ${WebPort} 端口签发证书，请确保该端口已开放。${plain}"

    # Stop panel temporarily
    echo -e "${yellow}正在临时停止面板...${plain}"
    systemctl stop x-ui 2> /dev/null || rc-service x-ui stop 2> /dev/null

    if [[ ${cert_exists} -eq 0 ]]; then
        # issue the certificate
        ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force
        ~/.acme.sh/acme.sh --issue -d ${domain} --listen-v6 --standalone --httpport ${WebPort} --force
        if [ $? -ne 0 ]; then
            echo -e "${red}签发证书失败，请检查日志。${plain}"
            rm -rf ~/.acme.sh/${domain}
            systemctl start x-ui 2> /dev/null || rc-service x-ui start 2> /dev/null
            return 1
        else
            echo -e "${green}签发证书成功，正在安装证书...${plain}"
        fi
    else
        echo -e "${green}使用现有证书，正在安装证书...${plain}"
    fi

    # Setup reload command
    reloadCmd="systemctl restart x-ui || rc-service x-ui restart"
    echo -e "${green}ACME 的默认 --reloadcmd 为： ${yellow}systemctl restart x-ui || rc-service x-ui restart${plain}"
    echo -e "${green}此命令将在每次签发和续期证书时运行。${plain}"
    read -rp "是否修改 ACME 的 --reloadcmd？(y/n)：" setReloadcmd
    if [[ "$setReloadcmd" == "y" || "$setReloadcmd" == "Y" ]]; then
        echo -e "\n${green}\t1.${plain} 预设：systemctl reload nginx ; systemctl restart x-ui"
        echo -e "${green}\t2.${plain} 输入自定义命令"
        echo -e "${green}\t0.${plain} 保留默认 reloadcmd"
        read -rp "请选择一个选项：" choice
        case "$choice" in
            1)
                echo -e "${green}reloadcmd 为： systemctl reload nginx ; systemctl restart x-ui${plain}"
                reloadCmd="systemctl reload nginx ; systemctl restart x-ui"
                ;;
            2)
                echo -e "${yellow}建议将 x-ui 重启命令放在最后${plain}"
                read -rp "请输入自定义 reloadcmd：" reloadCmd
                echo -e "${green}reloadcmd 为： ${reloadCmd}${plain}"
                ;;
            *)
                echo -e "${green}保留默认 reloadcmd${plain}"
                ;;
        esac
    fi

    # install the certificate
    local installOutput=""
    installOutput=$(~/.acme.sh/acme.sh --installcert -d ${domain} \
        --key-file /root/cert/${domain}/privkey.pem \
        --fullchain-file /root/cert/${domain}/fullchain.pem --reloadcmd "${reloadCmd}" 2>&1)
    local installRc=$?
    echo "${installOutput}"

    local installWroteFiles=0
    if echo "${installOutput}" | grep -q "Installing key to:" && echo "${installOutput}" | grep -q "Installing full chain to:"; then
        installWroteFiles=1
    fi

    if [[ -f "/root/cert/${domain}/privkey.pem" && -f "/root/cert/${domain}/fullchain.pem" && (${installRc} -eq 0 || ${installWroteFiles} -eq 1) ]]; then
        echo -e "${green}安装证书成功，正在启用自动续期...${plain}"
    else
        echo -e "${red}安装证书失败，正在退出。${plain}"
        if [[ ${cert_exists} -eq 0 ]]; then
            rm -rf ~/.acme.sh/${domain}
        fi
        systemctl start x-ui 2> /dev/null || rc-service x-ui start 2> /dev/null
        return 1
    fi

    # enable auto-renew
    ~/.acme.sh/acme.sh --upgrade --auto-upgrade
    if [ $? -ne 0 ]; then
        echo -e "${yellow}自动续期设置出现问题，证书详情：${plain}"
        ls -lah /root/cert/${domain}/
        # Secure permissions: private key readable only by owner
        chmod 600 $certPath/privkey.pem 2> /dev/null
        chmod 644 $certPath/fullchain.pem 2> /dev/null
    else
        echo -e "${green}自动续期设置成功，证书详情：${plain}"
        ls -lah /root/cert/${domain}/
        # Secure permissions: private key readable only by owner
        chmod 600 $certPath/privkey.pem 2> /dev/null
        chmod 644 $certPath/fullchain.pem 2> /dev/null
    fi

    # start panel
    systemctl start x-ui 2> /dev/null || rc-service x-ui start 2> /dev/null

    # Prompt user to set panel paths after successful certificate installation
    read -rp "是否将此证书设置为面板证书？(y/n)：" setPanel
    if [[ "$setPanel" == "y" || "$setPanel" == "Y" ]]; then
        local webCertFile="/root/cert/${domain}/fullchain.pem"
        local webKeyFile="/root/cert/${domain}/privkey.pem"

        if [[ -f "$webCertFile" && -f "$webKeyFile" ]]; then
            ${xui_folder}/x-ui cert -webCert "$webCertFile" -webCertKey "$webKeyFile"
            echo -e "${green}已为面板设置证书路径${plain}"
            echo -e "${green}证书文件：$webCertFile${plain}"
            echo -e "${green}私钥文件：$webKeyFile${plain}"
            echo ""
            echo -e "${green}访问地址：  https://${domain}:${existing_port}/${existing_webBasePath}${plain}"
            echo -e "${yellow}面板将重启以应用 SSL 证书...${plain}"
            systemctl restart x-ui 2> /dev/null || rc-service x-ui restart 2> /dev/null
        else
            echo -e "${red}错误：未找到域名 $domain 的证书或私钥文件。${plain}"
        fi
    else
        echo -e "${yellow}跳过面板证书路径设置。${plain}"
    fi

    return 0
}

# Detect local IP addresses (no external service needed, uses `ip a`)
# Prints one IP per line.
get_local_ipv4() {
    if command -v ip &> /dev/null; then
        ip -4 addr show scope global 2>/dev/null | awk '/inet / {split($2, a, "/"); print a[1]}' | grep -v '^127\.' | sort -u
    else
        hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^127\.' | sort -u
    fi
}

get_local_ipv6() {
    if command -v ip &> /dev/null; then
        ip -6 addr show scope global 2>/dev/null | awk '/inet6 / {split($2, a, "/"); print a[1]}' | sort -u
    else
        hostname -I 2>/dev/null | tr ' ' '\n' | grep ':' | grep -v '^fe80' | grep -v '^::1$' | sort -u
    fi
}

# Check if an IPv4 address is private, loopback, or link-local.
is_private_ipv4() {
    case "$1" in
        10.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*|192.168.*|127.*|169.254.*) return 0 ;;
        *) return 1 ;;
    esac
}

# Query external services for the public IPv4 (used when the machine only
# has private IPv4s, e.g. behind NAT). Prints the public IPv4, or nothing on failure.
get_external_public_ipv4() {
    local URL_lists=(
        "https://api.ip.sb/ip"
        "https://ipinfo.io/ip"
        "https://api4.ipify.org"
        "https://ipv4.icanhazip.com"
        "https://v4.api.ipinfo.io/ip"
        "https://ipv4.myexternalip.com/raw"
        "https://4.ident.me"
        "https://check-host.net/ip"
    )
    local ip_address=""
    for ip_address in "${URL_lists[@]}"; do
        local response=$(curl -s -w "\n%{http_code}" --max-time 3 "${ip_address}" 2> /dev/null)
        local http_code=$(echo "$response" | tail -n1)
        local ip_result=$(echo "$response" | head -n-1 | tr -d '[:space:]')
        if [[ "${http_code}" == "200" && -n "${ip_result}" ]] && [[ "$ip_result" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && ! is_private_ipv4 "$ip_result"; then
            echo "$ip_result"
            return 0
        fi
    done
    return 1
}

# IPv4 addresses to sign in a self-signed certificate.
# Prefers public local IPv4s; if the machine only has private IPv4s (NAT),
# fetches the public IPv4 from an external service instead, so the cert
# SAN is reachable from outside. Falls back to the local list if the
# external lookup fails.
get_sign_ipv4() {
    local local_ipv4_list=$(get_local_ipv4)
    local public_ipv4_list=""
    local ip=""
    for ip in $local_ipv4_list; do
        if ! is_private_ipv4 "$ip"; then
            public_ipv4_list+="${ip}"$'\n'
        fi
    done
    if [[ -n "$public_ipv4_list" ]]; then
        printf '%s' "$public_ipv4_list" | sort -u
        return 0
    fi
    # No public IPv4 attached locally (NAT/private network): try external services.
    echo -e "${yellow}本地 IPv4 为私有地址（NAT），正在从外部服务获取公网 IPv4...${plain}" >&2
    local external_ip=$(get_external_public_ipv4)
    if [[ -n "$external_ip" ]]; then
        echo "$external_ip"
        return 0
    fi
    # Last resort: local (private) IPv4s so the cert can still be generated.
    echo "$local_ipv4_list"
}

# Generate a self-signed certificate (CN=8620) covering local IPs and configure the panel.
# $1 = which IPs to include: "4" (IPv4 only), "6" (IPv6 only), "both"
# $2 = server IP (fallback for SSL_HOST)
# Sets SSL_CONFIGURED=1 on success, 0 on failure. Sets SSL_HOST to the first IP signed.
setup_self_signed_certificate() {
    local sign_mode="$1"
    local server_ip="$2"

    if ! command -v openssl &> /dev/null; then
        echo -e "${red}未找到 openssl，无法生成自签名证书。${plain}"
        SSL_CONFIGURED=0
        SSL_HOST="${server_ip}"
        return 1
    fi

    local ipv4_list=""
    local ipv6_list=""
    if [[ "$sign_mode" == "4" || "$sign_mode" == "both" ]]; then
        ipv4_list=$(get_sign_ipv4)
    fi
    if [[ "$sign_mode" == "6" || "$sign_mode" == "both" ]]; then
        ipv6_list=$(get_local_ipv6)
    fi

    if [[ -z "$ipv4_list" && -z "$ipv6_list" ]]; then
        echo -e "${red}未找到可签发的本地 IP 地址，跳过自签名证书。${plain}"
        SSL_CONFIGURED=0
        SSL_HOST="${server_ip}"
        return 1
    fi

    local san_list=""
    local first_ip=""
    local ip
    for ip in $ipv4_list $ipv6_list; do
        san_list="${san_list}IP:${ip},"
        [[ -z "$first_ip" ]] && first_ip="$ip"
    done
    san_list="${san_list%,}"

    local cert_dir="/root/cert"
    mkdir -p "$cert_dir"
    echo -e "${green}正在生成自签名证书（CN=8620，SAN：${san_list}）...${plain}"
    if ! openssl req -x509 -newkey rsa:2048 \
        -keyout "$cert_dir/privkey.pem" \
        -out "$cert_dir/fullchain.pem" \
        -days 3650 -nodes -subj "/CN=8620" \
        -addext "subjectAltName=${san_list}" > /dev/null 2>&1; then
        echo -e "${red}生成自签名证书失败。${plain}"
        SSL_CONFIGURED=0
        SSL_HOST="${server_ip}"
        return 1
    fi
    chmod 600 "$cert_dir/privkey.pem" 2> /dev/null
    chmod 644 "$cert_dir/fullchain.pem" 2> /dev/null

    ${xui_folder}/x-ui cert -webCert "$cert_dir/fullchain.pem" -webCertKey "$cert_dir/privkey.pem" > /dev/null 2>&1
    SSL_CONFIGURED=1
    SSL_HOST="${first_ip:-$server_ip}"
    echo -e "${green}✓ 自签名证书已配置（CN=8620，有效期 10 年）。${plain}"
    echo -e "${yellow}注意：由于证书为自签名，浏览器会显示警告；请继续访问即可。${plain}"
    return 0
}

# Reusable interactive SSL setup (domain or IP)
# Sets global `SSL_HOST` to the chosen domain/IP for Access URL usage
prompt_and_setup_ssl() {
    local panel_port="$1"
    local web_base_path="$2" # expected without leading slash
    local server_ip="$3"

    local ssl_choice=""

    echo -e "${yellow}请选择 SSL 证书设置方式：${plain}"
    echo -e "${green}1.${plain} 自签名证书（CN=8620，默认）"
    echo -e "${green}2.${plain} Let's Encrypt 域名证书（有效期 90 天，自动续期）"
    echo -e "${green}3.${plain} Let's Encrypt IP 地址证书（有效期 6 天，自动续期）"
    echo -e "${green}4.${plain} 自定义 SSL 证书（现有文件路径）"
    echo -e "${green}5.${plain} 跳过 SSL 设置（使用 HTTP，无证书）"
    echo -e "${blue}注意：${plain}选项 2 和 3 需要开放 80 端口，选项 4 需要手动输入路径。"
    read -rp "请选择一个选项（默认 1，自签名）：" ssl_choice
    ssl_choice="${ssl_choice// /}" # Trim whitespace

    # Default to 1 (self-signed) if input is empty or invalid
    if [[ "$ssl_choice" != "2" && "$ssl_choice" != "3" && "$ssl_choice" != "4" && "$ssl_choice" != "5" ]]; then
        ssl_choice="1"
    fi

    # 1 = certificate configured, 0 = skipped or failed; callers use it for the access URL
    SSL_CONFIGURED=0

    case "$ssl_choice" in
        1)
            # Self-signed certificate (default): CN=8620, sign local IPs
            echo -e "${green}使用自签名证书（CN=8620）...${plain}"
            local ipv4_list=$(get_local_ipv4)
            local ipv6_list=$(get_local_ipv6)
            echo -e "${yellow}检测到的本地 IP — IPv4：${ipv4_list:-无}，IPv6：${ipv6_list:-无}${plain}"
            echo -e "${green}1.${plain} 仅签发 IPv4"
            echo -e "${green}2.${plain} 仅签发 IPv6"
            echo -e "${green}3.${plain} 同时签发 IPv4 和 IPv6"
            local ip_choice=""
            read -rp "请选择一个选项（默认 3，两者都签发）：" ip_choice
            ip_choice="${ip_choice// /}"
            local sign_mode="both"
            case "$ip_choice" in
                1) sign_mode="4" ;;
                2) sign_mode="6" ;;
                *) sign_mode="both" ;;
            esac
            setup_self_signed_certificate "$sign_mode" "${server_ip}"
            ;;
        2)
            # User chose Let's Encrypt domain option
            echo -e "${green}使用 Let's Encrypt 签发域名证书...${plain}"
            if ssl_cert_issue; then
                SSL_CONFIGURED=1
                local cert_domain="${SSL_ISSUED_DOMAIN}"
                if [[ -z "${cert_domain}" ]]; then
                    cert_domain=$(~/.acme.sh/acme.sh --list 2> /dev/null | tail -1 | awk '{print $1}')
                fi

                if [[ -n "${cert_domain}" ]]; then
                    SSL_HOST="${cert_domain}"
                    echo -e "${green}✓ SSL 证书配置成功，域名：${cert_domain}${plain}"
                else
                    echo -e "${yellow}SSL 设置可能已完成，但提取域名失败${plain}"
                    SSL_HOST="${server_ip}"
                fi
            else
                echo -e "${red}域名模式的 SSL 证书设置失败。${plain}"
                SSL_HOST="${server_ip}"
            fi
            ;;
        3)
            # User chose Let's Encrypt IP certificate option
            echo -e "${green}使用 Let's Encrypt 签发 IP 证书（shortlived 短期配置）...${plain}"

            # Ask for optional IPv6
            local ipv6_addr=""
            read -rp "是否有要包含的 IPv6 地址？（留空跳过）：" ipv6_addr
            ipv6_addr="${ipv6_addr// /}" # Trim whitespace

            # Stop panel if running (port 80 needed)
            if [[ $release == "alpine" ]]; then
                rc-service x-ui stop > /dev/null 2>&1
            else
                systemctl stop x-ui > /dev/null 2>&1
            fi

            setup_ip_certificate "${server_ip}" "${ipv6_addr}"
            if [ $? -eq 0 ]; then
                SSL_CONFIGURED=1
                SSL_HOST="${server_ip}"
                echo -e "${green}✓ Let's Encrypt IP 证书配置成功${plain}"
            else
                echo -e "${red}✗ IP 证书设置失败，请检查 80 端口是否开放。${plain}"
                SSL_HOST="${server_ip}"
            fi
            ;;
        4)
            # User chose Custom Paths (User Provided) option
            echo -e "${green}使用自定义现有证书...${plain}"
            local custom_cert=""
            local custom_key=""
            local custom_domain=""

            # 3.1 Request Domain to compose Panel URL later
            read -rp "请输入证书签发对应的域名：" custom_domain
            custom_domain="${custom_domain// /}" # Remove spaces

            # 3.2 Loop for Certificate Path
            while true; do
                read -rp "输入证书路径（关键词：.crt / fullchain）：" custom_cert
                # Strip quotes if present
                custom_cert=$(echo "$custom_cert" | tr -d '"' | tr -d "'")

                if [[ -f "$custom_cert" && -r "$custom_cert" && -s "$custom_cert" ]]; then
                    break
                elif [[ ! -f "$custom_cert" ]]; then
                    echo -e "${red}错误：文件不存在！请重试。${plain}"
                elif [[ ! -r "$custom_cert" ]]; then
                    echo -e "${red}错误：文件存在但不可读（请检查权限）！${plain}"
                else
                    echo -e "${red}错误：文件为空！${plain}"
                fi
            done

            # 3.3 Loop for Private Key Path
            while true; do
                read -rp "输入私钥路径（关键词：.key / privatekey）：" custom_key
                # Strip quotes if present
                custom_key=$(echo "$custom_key" | tr -d '"' | tr -d "'")

                if [[ -f "$custom_key" && -r "$custom_key" && -s "$custom_key" ]]; then
                    break
                elif [[ ! -f "$custom_key" ]]; then
                    echo -e "${red}错误：文件不存在！请重试。${plain}"
                elif [[ ! -r "$custom_key" ]]; then
                    echo -e "${red}错误：文件存在但不可读（请检查权限）！${plain}"
                else
                    echo -e "${red}错误：文件为空！${plain}"
                fi
            done

            # 3.4 Apply Settings via x-ui binary
            ${xui_folder}/x-ui cert -webCert "$custom_cert" -webCertKey "$custom_key" > /dev/null 2>&1
            SSL_CONFIGURED=1

            # Set SSL_HOST for composing Panel URL
            if [[ -n "$custom_domain" ]]; then
                SSL_HOST="$custom_domain"
            else
                SSL_HOST="${server_ip}"
            fi

            echo -e "${green}✓ 已应用自定义证书路径。${plain}"
            echo -e "${yellow}注意：您需要自行在外部续期这些文件。${plain}"

            systemctl restart x-ui > /dev/null 2>&1 || rc-service x-ui restart > /dev/null 2>&1
            ;;
        5)
            echo -e "${yellow}跳过 SSL 设置，面板将使用 HTTP。${plain}"
            SSL_HOST="${server_ip}"
            ;;
        *)
            echo -e "${red}选项无效，跳过 SSL 设置。${plain}"
            SSL_HOST="${server_ip}"
            ;;
    esac
}

config_after_install() {
    local existing_hasDefaultCredential=$(${xui_folder}/x-ui setting -show true | grep -Eo 'hasDefaultCredential: .+' | awk '{print $2}')
    local existing_webBasePath=$(${xui_folder}/x-ui setting -show true | grep -Eo 'webBasePath: .+' | awk '{print $2}' | sed 's#^/##')
    local existing_port=$(${xui_folder}/x-ui setting -show true | grep -Eo 'port: .+' | awk '{print $2}')
    # Properly detect empty cert by checking if cert: line exists and has content after it
    local existing_cert=$(${xui_folder}/x-ui setting -getCert true | grep 'cert:' | awk -F': ' '{print $2}' | tr -d '[:space:]')
    # Prefer local detection (`ip a`); fall back to external services.
    # Use a public IPv4 when one is attached; otherwise take the first local IPv4.
    local server_ip=""
    local local_ipv4_list=$(get_local_ipv4 2>/dev/null)
    local candidate_ip=""
    for candidate_ip in $local_ipv4_list; do
        case "$candidate_ip" in
            10.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*|192.168.*|127.*|169.254.*) ;;
            *) server_ip="$candidate_ip"; break ;;
        esac
    done
    if [[ -z "$server_ip" ]]; then
        local URL_lists=(
            "https://api4.ipify.org"
            "https://ipv4.icanhazip.com"
            "https://v4.api.ipinfo.io/ip"
            "https://ipv4.myexternalip.com/raw"
            "https://4.ident.me"
            "https://check-host.net/ip"
        )
        for ip_address in "${URL_lists[@]}"; do
            local response=$(curl -s -w "\n%{http_code}" --max-time 3 "${ip_address}" 2> /dev/null)
            local http_code=$(echo "$response" | tail -n1)
            local ip_result=$(echo "$response" | head -n-1 | tr -d '[:space:]')
            if [[ "${http_code}" == "200" && -n "${ip_result}" ]]; then
                server_ip="${ip_result}"
                break
            fi
        done
    fi
    if [[ -z "$server_ip" ]]; then
        # Last resort: first local IPv4 even if private
        server_ip=$(echo "$local_ipv4_list" | head -n1)
    fi

    if [[ ${#existing_webBasePath} -lt 4 ]]; then
        if [[ "$existing_hasDefaultCredential" == "true" ]]; then
            local config_webBasePath=$(gen_random_string 18)
            local config_username=$(gen_random_string 10)
            local config_password=$(gen_random_string 10)

            read -rp "是否自定义面板端口设置？（否则将使用随机端口）[y/n]：" config_confirm
            if [[ "${config_confirm}" == "y" || "${config_confirm}" == "Y" ]]; then
                read -rp "请设置面板端口：" config_port
                echo -e "${yellow}您的面板端口为：${config_port}${plain}"
            else
                local config_port=$(shuf -i 1024-62000 -n 1)
                echo -e "${yellow}已生成随机端口：${config_port}${plain}"
            fi

            printf '%s' "${config_password}" | ${xui_folder}/x-ui setting -username "${config_username}" -password-stdin -port "${config_port}" -webBasePath "${config_webBasePath}"

            # Fresh install with no certificate: prompt for SSL setup
            # (default: self-signed CN=8620, sign both IPv4 and IPv6),
            # matching the other install paths. Still optional: option 5
            # skips and leaves the panel on HTTP.
            if [[ -z "${existing_cert}" ]]; then
                echo ""
                echo -e "${green}═══════════════════════════════════════════${plain}"
                echo -e "${green}           SSL 证书设置（推荐）            ${plain}"
                echo -e "${green}═══════════════════════════════════════════${plain}"
                echo -e "${yellow}Let's Encrypt 现已支持域名和 IP 地址！${plain}"
                echo ""
                prompt_and_setup_ssl "${config_port}" "${config_webBasePath}" "${server_ip}"
            fi

            # Display final credentials and access information
            echo ""
            echo -e "${green}═══════════════════════════════════════════${plain}"
            echo -e "${green}              面板安装完成！               ${plain}"
            echo -e "${green}═══════════════════════════════════════════${plain}"
            echo -e "${green}用户名：     ${config_username}${plain}"
            echo -e "${green}密码：       ${config_password}${plain}"
            echo -e "${green}端口：       ${config_port}${plain}"
            echo -e "${green}访问路径：   ${config_webBasePath}${plain}"
            if [[ "${SSL_CONFIGURED}" == "1" ]]; then
                echo -e "${green}访问地址：   https://${SSL_HOST}:${config_port}/${config_webBasePath}${plain}"
            elif [[ -n "${existing_cert}" ]]; then
                echo -e "${green}访问地址：   https://${server_ip}:${config_port}/${config_webBasePath}${plain}"
            else
                echo -e "${green}访问地址：   http://${server_ip}:${config_port}/${config_webBasePath}${plain}"
                echo -e "${yellow}⚠ SSL 证书：未配置（面板使用 HTTP）${plain}"
            fi
            echo -e "${green}═══════════════════════════════════════════${plain}"
            echo -e "${yellow}⚠ 重要：请妥善保存这些凭据！${plain}"
        else
            local config_webBasePath=$(gen_random_string 18)
            echo -e "${yellow}WebBasePath 缺失或太短，正在生成新的...${plain}"
            ${xui_folder}/x-ui setting -webBasePath "${config_webBasePath}"
            echo -e "${green}新的 WebBasePath：${config_webBasePath}${plain}"

            # If the panel is already installed but no certificate is configured, prompt for SSL now
            if [[ -z "${existing_cert}" ]]; then
                echo ""
                echo -e "${green}═══════════════════════════════════════════${plain}"
                echo -e "${green}           SSL 证书设置（推荐）            ${plain}"
                echo -e "${green}═══════════════════════════════════════════${plain}"
                echo -e "${yellow}Let's Encrypt 现已支持域名和 IP 地址！${plain}"
                echo ""
                prompt_and_setup_ssl "${existing_port}" "${config_webBasePath}" "${server_ip}"
                if [[ "${SSL_CONFIGURED}" == "1" ]]; then
                    echo -e "${green}访问地址：   https://${SSL_HOST}:${existing_port}/${config_webBasePath}${plain}"
                else
                    echo -e "${green}访问地址：   http://${server_ip}:${existing_port}/${config_webBasePath}${plain}"
                    echo -e "${yellow}⚠ SSL 证书：未配置（面板使用 HTTP）${plain}"
                fi
            else
                # If a cert already exists, just show the access URL
                echo -e "${green}访问地址：  https://${server_ip}:${existing_port}/${config_webBasePath}${plain}"
            fi
        fi
    else
        if [[ "$existing_hasDefaultCredential" == "true" ]]; then
            local config_username=$(gen_random_string 10)
            local config_password=$(gen_random_string 10)

            echo -e "${yellow}检测到默认凭据，需要进行安全更新...${plain}"
            printf '%s' "${config_password}" | ${xui_folder}/x-ui setting -username "${config_username}" -password-stdin
            echo -e "已生成新的随机登录凭据："
            echo -e "###############################################"
            echo -e "${green}用户名：${config_username}${plain}"
            echo -e "${green}密码：${config_password}${plain}"
            echo -e "###############################################"
        else
            echo -e "${green}用户名、密码和 WebBasePath 已正确设置。${plain}"
        fi

        # Existing install: if no cert configured, prompt user for SSL setup
        # Properly detect empty cert by checking if cert: line exists and has content after it
        existing_cert=$(${xui_folder}/x-ui setting -getCert true | grep 'cert:' | awk -F': ' '{print $2}' | tr -d '[:space:]')
        if [[ -z "$existing_cert" ]]; then
            echo ""
            echo -e "${green}═══════════════════════════════════════════${plain}"
            echo -e "${green}           SSL 证书设置（推荐）            ${plain}"
            echo -e "${green}═══════════════════════════════════════════${plain}"
            echo -e "${yellow}Let's Encrypt 现已支持域名和 IP 地址！${plain}"
            echo ""
            prompt_and_setup_ssl "${existing_port}" "${existing_webBasePath}" "${server_ip}"
            if [[ "${SSL_CONFIGURED}" == "1" ]]; then
                echo -e "${green}访问地址：   https://${SSL_HOST}:${existing_port}/${existing_webBasePath}${plain}"
            else
                echo -e "${green}访问地址：   http://${server_ip}:${existing_port}/${existing_webBasePath}${plain}"
                echo -e "${yellow}⚠ SSL 证书：未配置（面板使用 HTTP）${plain}"
            fi
        else
            echo -e "${green}SSL 证书已配置，无需操作。${plain}"
        fi
    fi

    ${xui_folder}/x-ui migrate
}

# Pin the SHA256 of update.sh so the panel can be updated from the web UI
# without manually setting XUI_UPDATE_SHA256. The hash is pinned for the
# update.sh at the installed release tag (tag_version, e.g. v2.9.4-c6): a
# tag is immutable, so the pinned hash never goes stale. The panel
# downloads the updater from the same tag URL and verifies it against
# this value, so the drop-in must be written before the service is
# (re)started. After every successful panel update, update.sh re-pins the
# hash for the newly installed tag. A failed download only warns; the
# install still succeeds and the panel update stays unavailable until the
# variable is set.
config_update_sha256() {
    # The panel now verifies update.sh against the digest embedded in
    # the binary at build time, so the legacy install-time pin drop-in
    # is removed instead of refreshed: a stale pin must never block a
    # panel update again. No-op on Alpine (no systemd drop-in).
    if [[ "${release}" == "alpine" ]]; then
        return 0
    fi
    local dropin_file="${xui_service}/x-ui.service.d/update-sha256.conf"
    if [[ -f "${dropin_file}" ]]; then
        rm -f "${dropin_file}"
        systemctl daemon-reload > /dev/null 2>&1 || true
        echo -e "${green}已移除旧版 update.sh SHA256 固定值；面板更新将使用二进制中内置的摘要进行校验。${plain}"
    fi
}

install_x-ui() {
    cd ${xui_folder%/x-ui}/

    # Download resources
    if [ $# == 0 ]; then
        tag_version=$(curl -Ls "https://api.github.com/repos/yodit10124/3x-ui/releases/latest" | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/')
        if [[ ! -n "$tag_version" ]]; then
            echo -e "${yellow}正在尝试通过 IPv4 获取版本...${plain}"
            tag_version=$(curl -4 -Ls "https://api.github.com/repos/yodit10124/3x-ui/releases/latest" | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/')
            if [[ ! -n "$tag_version" ]]; then
                echo -e "${red}获取 x-ui 版本失败，可能是 GitHub API 限制，请稍后重试${plain}"
                exit 1
            fi
        fi
        if [[ ! "${tag_version}" =~ ^v[0-9A-Za-z._-]+$ ]]; then
            echo -e "${red}GitHub API 返回的发行版标签无效：${tag_version}${plain}"
            exit 1
        fi
        echo -e "已获取 x-ui 最新版本：${tag_version}，开始安装..."
        curl -4fLRo ${xui_folder}-linux-$(arch).tar.gz https://github.com/yodit10124/3x-ui/releases/download/${tag_version}/x-ui-linux-$(arch).tar.gz
        if [[ $? -ne 0 ]]; then
            echo -e "${red}下载 x-ui 失败，请确保您的服务器可以访问 GitHub ${plain}"
            exit 1
        fi
        verify_tarball_sha256 ${xui_folder}-linux-$(arch).tar.gz "https://github.com/yodit10124/3x-ui/releases/download/${tag_version}/x-ui-linux-$(arch).tar.gz"
    else
        tag_version=$1
        # The tag is interpolated into download URLs below; only a
        # plain release-tag shape is accepted (same check
        # config_update_sha256 applies).
        if [[ ! "${tag_version}" =~ ^v[0-9A-Za-z._-]+$ ]]; then
            echo -e "${red}版本格式无效：${tag_version}（应为类似 v2.9.4-c7 的发行版标签），退出安装。${plain}"
            exit 1
        fi
        tag_version_numeric=${tag_version#v}
        min_version="2.3.5"

        if [[ "$(printf '%s\n' "$min_version" "$tag_version_numeric" | sort -V | head -n1)" != "$min_version" ]]; then
            echo -e "${red}请使用更新的版本（至少 v2.3.5），退出安装。${plain}"
            exit 1
        fi

        url="https://github.com/yodit10124/3x-ui/releases/download/${tag_version}/x-ui-linux-$(arch).tar.gz"
        echo -e "开始安装 x-ui $1"
        curl -4fLRo ${xui_folder}-linux-$(arch).tar.gz ${url}
        if [[ $? -ne 0 ]]; then
            echo -e "${red}下载 x-ui $1 失败，请检查该版本是否存在 ${plain}"
            exit 1
        fi
        verify_tarball_sha256 ${xui_folder}-linux-$(arch).tar.gz "${url}"
    fi

    # Stop x-ui service and remove old resources
    if [[ -e ${xui_folder}/ ]]; then
        if [[ $release == "alpine" ]]; then
            rc-service x-ui stop
        else
            systemctl stop x-ui
        fi
        check_xui_folder_safe
        rm ${xui_folder}/ -rf
    fi

    # Extract resources and set permissions
    tar zxvf x-ui-linux-$(arch).tar.gz
    rm x-ui-linux-$(arch).tar.gz -f

    cd x-ui
    chmod +x x-ui
    chmod +x x-ui.sh

    # Check the system's architecture and rename the file accordingly
    if [[ $(arch) == "armv5" || $(arch) == "armv6" || $(arch) == "armv7" ]]; then
        mv bin/xray-linux-$(arch) bin/xray-linux-arm
        chmod +x bin/xray-linux-arm
    fi
    chmod +x x-ui bin/xray-linux-$(arch)

    # Update x-ui cli and se set permission. The menu script ships
    # inside the (checksum-verified) tarball at exactly this release
    # version, so install that copy instead of downloading x-ui.sh
    # from the rolling main branch (audit M-4). Very old tarballs
    # without it fall back to the same release tag, never main.
    if [ -f "x-ui.sh" ]; then
        cp -f x-ui.sh /usr/bin/x-ui
    else
        curl -4fLRo /usr/bin/x-ui https://raw.githubusercontent.com/yodit10124/3x-ui/${tag_version}/x-ui.sh
        if [[ $? -ne 0 ]]; then
            echo -e "${red}下载 x-ui.sh 失败${plain}"
            exit 1
        fi
    fi
    chmod +x /usr/bin/x-ui
    # Panel state (database, logs) is not world-readable (audit L-14).
    mkdir -p /etc/x-ui /var/log/x-ui
    chmod 700 /etc/x-ui /var/log/x-ui
    config_after_install

    # Etckeeper compatibility
    if [ -d "/etc/.git" ]; then
        if [ -f "/etc/.gitignore" ]; then
            if ! grep -q "x-ui/x-ui.db" "/etc/.gitignore"; then
                echo "" >> "/etc/.gitignore"
                echo "x-ui/x-ui.db" >> "/etc/.gitignore"
                echo -e "${green}已为 etckeeper 将 x-ui.db 添加到 /etc/.gitignore${plain}"
            fi
        else
            echo "x-ui/x-ui.db" > "/etc/.gitignore"
            echo -e "${green}已创建 /etc/.gitignore 并为 etckeeper 添加 x-ui.db${plain}"
        fi
    fi

    if [[ $release == "alpine" ]]; then
        curl -4fLRo /etc/init.d/x-ui https://raw.githubusercontent.com/yodit10124/3x-ui/${tag_version}/x-ui.rc
        if [[ $? -ne 0 ]]; then
            echo -e "${red}下载 x-ui.rc 失败${plain}"
            exit 1
        fi
        chmod +x /etc/init.d/x-ui
        rc-update add x-ui
        rc-service x-ui start
    else
        # Install systemd service file
        service_installed=false

        if [ -f "x-ui.service" ]; then
            echo -e "${green}在解压文件中找到 x-ui.service，正在安装...${plain}"
            cp -f x-ui.service ${xui_service}/ > /dev/null 2>&1
            if [[ $? -eq 0 ]]; then
                service_installed=true
            fi
        fi

        if [ "$service_installed" = false ]; then
            case "${release}" in
                ubuntu | debian | armbian)
                    if [ -f "x-ui.service.debian" ]; then
                        echo -e "${green}在解压文件中找到 x-ui.service.debian，正在安装...${plain}"
                        cp -f x-ui.service.debian ${xui_service}/x-ui.service > /dev/null 2>&1
                        if [[ $? -eq 0 ]]; then
                            service_installed=true
                        fi
                    fi
                    ;;
                arch | manjaro | parch)
                    if [ -f "x-ui.service.arch" ]; then
                        echo -e "${green}在解压文件中找到 x-ui.service.arch，正在安装...${plain}"
                        cp -f x-ui.service.arch ${xui_service}/x-ui.service > /dev/null 2>&1
                        if [[ $? -eq 0 ]]; then
                            service_installed=true
                        fi
                    fi
                    ;;
                *)
                    if [ -f "x-ui.service.rhel" ]; then
                        echo -e "${green}在解压文件中找到 x-ui.service.rhel，正在安装...${plain}"
                        cp -f x-ui.service.rhel ${xui_service}/x-ui.service > /dev/null 2>&1
                        if [[ $? -eq 0 ]]; then
                            service_installed=true
                        fi
                    fi
                    ;;
            esac
        fi

        # If service file not found in tar.gz, download from GitHub
        if [ "$service_installed" = false ]; then
            echo -e "${yellow}在 tar.gz 中未找到服务文件，正在从 GitHub 下载...${plain}"
            case "${release}" in
                ubuntu | debian | armbian)
                    curl -4fLRo ${xui_service}/x-ui.service https://raw.githubusercontent.com/yodit10124/3x-ui/${tag_version}/x-ui.service.debian > /dev/null 2>&1
                    ;;
                arch | manjaro | parch)
                    curl -4fLRo ${xui_service}/x-ui.service https://raw.githubusercontent.com/yodit10124/3x-ui/${tag_version}/x-ui.service.arch > /dev/null 2>&1
                    ;;
                *)
                    curl -4fLRo ${xui_service}/x-ui.service https://raw.githubusercontent.com/yodit10124/3x-ui/${tag_version}/x-ui.service.rhel > /dev/null 2>&1
                    ;;
            esac

            if [[ $? -ne 0 ]]; then
                echo -e "${red}从 GitHub 安装 x-ui.service 失败${plain}"
                exit 1
            fi
            service_installed=true
        fi

        if [ "$service_installed" = true ]; then
            echo -e "${green}正在设置 systemd 服务...${plain}"
            chown root:root ${xui_service}/x-ui.service > /dev/null 2>&1
            chmod 644 ${xui_service}/x-ui.service > /dev/null 2>&1
            config_update_sha256
            systemctl daemon-reload
            systemctl enable x-ui
            systemctl start x-ui
        else
            echo -e "${red}安装 x-ui.service 文件失败${plain}"
            exit 1
        fi
    fi

    echo -e "${green}x-ui ${tag_version}${plain} 安装完成，正在运行..."
    echo -e ""
    echo -e "┌───────────────────────────────────────────────────────┐
│  ${blue}x-ui 控制菜单用法（子命令）：${plain}                        │
│                                                       │
│  ${blue}x-ui${plain}              - 管理脚本                         │
│  ${blue}x-ui start${plain}        - 启动                             │
│  ${blue}x-ui stop${plain}         - 停止                             │
│  ${blue}x-ui restart${plain}      - 重启                             │
│  ${blue}x-ui status${plain}       - 当前状态                         │
│  ${blue}x-ui settings${plain}     - 当前设置                         │
│  ${blue}x-ui enable${plain}       - 启用开机自启                     │
│  ${blue}x-ui disable${plain}      - 禁用开机自启                     │
│  ${blue}x-ui log${plain}          - 查看日志                         │
│  ${blue}x-ui banlog${plain}       - 查看 Fail2ban 封禁日志           │
│  ${blue}x-ui update${plain}       - 更新                             │
│  ${blue}x-ui legacy${plain}       - 旧版本                           │
│  ${blue}x-ui install${plain}      - 安装                             │
│  ${blue}x-ui uninstall${plain}    - 卸载                             │
└───────────────────────────────────────────────────────┘"
}

echo -e "${green}正在运行...${plain}"
install_base
install_x-ui $1
