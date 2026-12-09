package config

func (c *SecurityConfig) GetJWTSecret() []byte {
	return []byte(c.JWT.SecretKey)
}
