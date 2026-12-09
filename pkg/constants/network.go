package constants

const (
	DefaultServerHost   = "localhost"
	DefaultServerPort   = 8080
	DefaultServerURL    = "http://localhost:8080"
	DefaultFrontendPort = 5173
	DefaultDatabasePort = 5432
)

var DefaultAllowedOrigins = []string{
	"http://localhost:5173",
	"http://localhost:3000",
	"http://127.0.0.1:5173",
	"http://127.0.0.1:3000",
}
