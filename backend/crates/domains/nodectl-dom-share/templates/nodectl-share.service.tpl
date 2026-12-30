[Unit]
Description=Protected node distribution
After=network-online.target

[Service]
Type=simple
Group=www-data
ExecStart=/usr/local/bin/nodectl share serve --from-systemd
Restart=on-failure
RestartSec=2
RuntimeDirectory=nodectl-share
RuntimeDirectoryMode=0750
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
PrivateNetwork=true
ProtectSystem=strict
ReadWritePaths=-/var/lib/dmit-node/proxy-access
ProtectHome=read-only
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=CAP_CHOWN
TasksMax=16
MemoryMax=128M
LimitNOFILE=128
StandardOutput=null

[Install]
WantedBy=multi-user.target
