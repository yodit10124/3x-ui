package service

import (
	"encoding/json"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/reflect_util"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"gorm.io/gorm"
	"reflect"
)

func (s *SettingService) UpdateAllSetting(allSetting *entity.AllSetting) error {
	if err := allSetting.CheckValid(); err != nil {
		return err
	}

	v := reflect.ValueOf(allSetting).Elem()
	t := reflect.TypeFor[entity.AllSetting]()
	fields := reflect_util.GetFields(t)
	type keyValue struct{ key, value string }
	pairs := make([]keyValue, 0, len(fields))
	for _, field := range fields {
		key := field.Tag.Get("json")
		// Runtime-only response fields are not database settings.
		if key == "" || key == "-" || key == "mustChangePassword" {
			continue
		}
		fieldV := v.FieldByName(field.Name)
		value := fmt.Sprint(fieldV.Interface())
		// M7: GetAllSetting returns "******" for secret settings; a
		// round-tripped placeholder must not overwrite the stored secret.
		if secretSettingKeys[key] && value == "******" {
			continue
		}
		pairs = append(pairs, keyValue{key, value})
	}

	// L-9: validate the whole batch before writing anything. The
	// old loop saved field by field, so e.g. a rejected
	// externalTrafficInformURI still left externalTrafficInformEnable
	// (an earlier field) switched on — the API reported an error
	// while part of the update had already taken effect.
	for _, pair := range pairs {
		if err := validateSettingValue(pair.key, pair.value); err != nil {
			return err
		}
	}

	db := database.GetDB()
	if db == nil {
		return common.NewError("database is not initialized")
	}
	// One transaction: a database failure mid-batch must not leave
	// half the settings applied either.
	return db.Transaction(func(tx *gorm.DB) error {
		for _, pair := range pairs {
			if err := s.saveSettingTo(tx, pair.key, pair.value); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SettingService) GetDefaultXrayConfig() (any, error) {
	var jsonData any
	err := json.Unmarshal([]byte(xrayTemplateConfig), &jsonData)
	if err != nil {
		return nil, err
	}
	return jsonData, nil
}

func (s *SettingService) GetDefaultSettings(host string) (any, error) {
	type settingFunc func() (any, error)
	settings := map[string]settingFunc{
		"expireDiff":    func() (any, error) { return s.GetExpireDiff() },
		"trafficDiff":   func() (any, error) { return s.GetTrafficDiff() },
		"pageSize":      func() (any, error) { return s.GetPageSize() },
		"defaultCert":   func() (any, error) { return s.GetCertFile() },
		"defaultKey":    func() (any, error) { return s.GetKeyFile() },
		"remarkModel":   func() (any, error) { return s.GetRemarkModel() },
		"datepicker":    func() (any, error) { return s.GetDatepicker() },
		"ipLimitEnable": func() (any, error) { return s.GetIpLimitEnable() },
	}

	result := make(map[string]any)

	for key, fn := range settings {
		value, err := fn()
		if err != nil {
			return "", err
		}
		result[key] = value
	}

	return result, nil
}
