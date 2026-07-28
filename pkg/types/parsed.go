package types

type DockerService struct {
	Name        string
	Image       string
	Ports       []string
	Volumes     []string
	Environment []string
	Privileged  bool
	User        string
	Restart     string
	HealthCheck bool
	NetworkMode string
	CPULimit    string
	MemoryLimit string
	Secrets     []string
}

type DockerCompose struct {
	Version  string
	Services []DockerService
}

type DockerContainer struct {
	ID             string
	Name           string
	Image          string
	Status         string
	Privileged     bool
	Ports          []string
	Mounts         []string
	User           string
	HasDockerSock  bool
	HostPID        bool
	CapAdd         []string
	CapDrop        []string
	ReadonlyRootfs bool
}

type DockerImage struct {
	ID        string
	Tag       string
	Size      int64
	CreatedAt string
}

type DockerData struct {
	Compose    *DockerCompose
	Containers []DockerContainer
	Images     []DockerImage
}

type DockerfileDirective struct {
	Instruction string
	Value       string
	Line        int
}

type DockerfileData struct {
	Path           string
	BaseImage      string
	Directives     []DockerfileDirective
	HasRootUser    bool
	HasMultiStage  bool
	HasHealthCheck bool
	ExposedPorts   []string
}

type FirewallStatus int

const (
	FirewallUnknown FirewallStatus = iota
	FirewallActive
	FirewallInactive
)

type LinuxFileInfo struct {
	Path            string
	Permissions     string
	Owner           string
	Group           string
	Size            int64
	IsWorldWritable bool
	IsSymlink       bool
}

type LinuxPortInfo struct {
	Port     int
	Protocol string
	Process  string
	Address  string
}

type LinuxData struct {
	Files            []LinuxFileInfo
	PrivateKeys      []string
	OpenPorts        []LinuxPortInfo
	DiskUsage        float64
	MemoryUsage      float64
	SwapEnabled      bool
	FirewallStatus   FirewallStatus
	InContainer      bool
	SensitiveFiles   []LinuxFileInfo
	WorldWritableDir []string
	SUIDBinaries     []LinuxFileInfo
	SGIDBinaries     []LinuxFileInfo
	SudoNoPassword   bool
	DuplicateUID0    bool
	PasswdPerms      string
	ShadowPerms      string
	CronPerms        string
	PendingUpdates   int
	InsecureMounts   []string
	KernelVersion    string
	KernelRelease    string
}

type NginxServer struct {
	ServerName string
	ListenPort int
	SSLEnabled bool
	HSTS       bool
	Protocols  []string
	Gzip       bool
	Version    string
}

type NginxData struct {
	Servers []NginxServer
	Config  string
}

type CaddyData struct {
	Config string
}

type SSHData struct {
	File                 string
	PermitRootLogin      string
	PasswordAuth         string
	PubkeyAuth           string
	Port                 string
	Protocol             string
	MaxAuthTries         string
	ClientAliveInterval  string
	PermitEmptyPasswords string
}

type PostgresData struct {
	Config     string
	HBA        string
	AuthMethod string
	ListenAddr string
	Port       string
	SSLEnabled bool
	MaxConn    string
}

type RedisData struct {
	File          string
	Bind          string
	Port          string
	RequirePass   bool
	ProtectedMode string
	AppendOnly    bool
}

type TLSData struct {
	Path         string
	Subject      string
	Issuer       string
	NotBefore    string
	NotAfter     string
	DaysUntilExp int
	SelfSigned   bool
	IsCA         bool
	Protocols    []string
}

type EnvFile struct {
	Path    string
	Vars    map[string]string
	Secrets []string
}

type EnvData struct {
	EnvFiles []EnvFile
}

type SecretMatch struct {
	Pattern string
	Value   string
	Line    int
	File    string
}

type SecretsData struct {
	File    string
	Matches []SecretMatch
}
