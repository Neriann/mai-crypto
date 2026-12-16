package fileapi

const (
	Register       = "/v1/register"
	Login          = "/v1/login"
	Logout         = "/v1/logout"
	Files          = "/v1/files"
	MaxCredentials = 4096
)

type Credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

type Session struct {
	Token string `json:"token"`
}

type Error struct {
	Message string `json:"error"`
}

type File struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}
