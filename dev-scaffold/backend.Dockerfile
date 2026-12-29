FROM nodectl-dev-rust:1.99.1
WORKDIR /workspace/backend
CMD ["cargo", "run", "--manifest-path", "/workspace/backend/Cargo.toml", "--bin", "nodectl", "--", "--config-dir", "/data/config", "--state-dir", "/data/state", "admin", "serve", "--origin", "http://localhost:3100", "--development"]
