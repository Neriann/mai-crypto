package fileapi

const (
	Register       = "/v1/register"
	Login          = "/v1/login"
	Logout         = "/v1/logout"
	Files          = "/v1/files"
	Refresh        = "/v1/refresh"
	Operations     = "/v1/operations"
	MaxCredentials = 4096
)

type Credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

type Session struct {
	Token   string `json:"token"`
	Refresh string `json:"refresh"`
}

type Error struct {
	Message string `json:"error"`
}

type File struct {
	AddedAt int64  `json:"added_at_ns,omitempty"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
}

const (
	Upload    = "upload"
	Download  = "download"
	Expired   = "expired"
	Pending   = "pending"
	Completed = "completed"
	Cancelled = "cancelled"
)

const PublicationUnknown = "publication_unknown"

type Operation struct {
	CreatedAt int64  `json:"created_at_ns,omitempty"`
	UpdatedAt int64  `json:"updated_at_ns,omitempty"`
	Type      string `json:"type"`
	ID        string `json:"operation_id"`
	Name      string `json:"name"`
	Digest    string `json:"sha256"`
	Status    string `json:"status"`
	Size      int64  `json:"size"`
}

type UploadIntent struct {
	Type string `json:"type,omitempty"`
	ID   string `json:"operation_id"`
	Name string `json:"name"`
}

type Publication struct {
	Ticket string `json:"ticket"`
	Digest string `json:"sha256"`
}
