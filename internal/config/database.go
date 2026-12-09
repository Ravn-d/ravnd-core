package config

import "fmt"

func (c *DatabaseConfig) GetDSN() string {
	return "host=" + c.Host +
		" port=" + fmt.Sprintf("%d", c.Port) +
		" dbname=" + c.Name +
		" user=" + c.User +
		" password=" + c.Password +
		" sslmode=" + c.SSLMode
}
