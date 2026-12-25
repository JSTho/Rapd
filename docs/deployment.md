# Production Deployment Guide - Rapidly Migration Network

This guide explains how to deploy Rapidly nodes with temporary leader consensus on production servers.

## Architecture Overview

**IMPORTANT**: Production nodes use **MAINNET** configuration (network_id, ports, seeds) but with temporary consensus enabled internally. This ensures:
- External compatibility with existing mainnet infrastructure
- No P2P cross-talk with test/migration networks
- Shared LMDB with legacy chain
- Controlled consensus via leader/follower model

## Prerequisites

- Docker and Docker Compose installed
- Access to existing MAINNET blockchain data (LMDB)
- For leader node: DPoS Ed25519 keypair
- Minimum 4GB RAM, 2 CPU cores
- 150GB+ disk space for blockchain data

## Quick Start

### 1. Prepare Environment

```bash
# Clone repository
git clone https://github.com/JSTho/Rapd.git
cd Rapd/scripts

# Copy environment template
cp .env.prod.example .env

# Edit .env with your configuration
nano .env
```

### 2. Configure Node

Edit `.env` file:

**For Leader Node (seed1):**
```bash
NODE_NAME=seed1
NODE_ROLE=leader
DELEGATE_PUBLIC_ADDRESS=YOUR_DELEGATE_PUBLIC_ADDRESS
DELEGATE_SECRET_KEY=YOUR_DELEGATE_SECRET_KEY
DATA_DIR=/var/lib/rapidly
```

**For Follower Node (seed2/3/4):**
```bash
NODE_NAME=seed2
NODE_ROLE=follower
DATA_DIR=/var/lib/rapidly
```

### 3. Prepare the Data Directory

The program in the container runs as user id 1000 and has to own the data directory. An existing block database
belongs in its subdirectory `bc/lmdb`.

```bash
sudo mkdir -p /var/lib/rapidly
sudo chown -R 1000:1000 /var/lib/rapidly
```

### 4. Start Node

```bash
# Build the image from this source tree
docker compose -f docker-compose.migration.prod.yml build

# Start node
docker compose -f docker-compose.migration.prod.yml up -d

# View logs
docker compose -f docker-compose.migration.prod.yml logs -f
```

## Configuration Details

### Network Settings (MAINNET)

| Parameter | Value | Description |
|-----------|-------|-------------|
| Network ID | MAINNET | Uses production network identifier |
| P2P Port | 18280 | Peer-to-peer communication |
| RPC Port | 18281 | RPC API endpoint |
| ZMQ Port | 18282 | ZeroMQ messaging |

### Node Roles

#### Leader Node
- Generates blocks on 30-second slots
- Signs blocks with Ed25519 keypair
- Requires `DELEGATE_PUBLIC_ADDRESS` and `DELEGATE_SECRET_KEY`
- Must be one of authorized seed addresses (1-4)

#### Follower Node
- Validates blocks from leader
- Verifies Ed25519 signatures
- Syncs blockchain from leader and peers
- No credentials required

### Authorized Leader Addresses

Only these addresses can act as leaders (defined in `cryptonote_config.h`):

1. `NETWORK_DATA_NODE_PUBLIC_ADDRESS_1` - seed1
2. `NETWORK_DATA_NODE_PUBLIC_ADDRESS_2` - seed2
3. `NETWORK_DATA_NODE_PUBLIC_ADDRESS_3` - seed3
4. `NETWORK_DATA_NODE_PUBLIC_ADDRESS_4` - seed4

## Building Custom Images

### Build Multi-Architecture Image

Run the script in the top directory of the source tree. It pushes to the image name set in `IMAGE_NAME`.

```bash
# Build and push to Docker Hub
scripts/build-and-push.sh

# Build with custom tag
scripts/build-and-push.sh --tag v1.0.0

# Build without cache
scripts/build-and-push.sh --no-cache
```

### Build for Single Architecture

```bash
# For amd64 only
scripts/build-and-push.sh --platform linux/amd64

# For arm64 only (e.g., AWS Graviton)
scripts/build-and-push.sh --platform linux/arm64
```

## Monitoring

### Health Checks

```bash
# Check node status
docker compose -f docker-compose.migration.prod.yml ps

# Check RPC endpoint
curl http://localhost:18281/get_info
```

### Log Monitoring

```bash
# Follow logs
docker logs -f rapidly-migration-seed1

# View specific log files
tail -f /var/lib/rapidly/logs/rapidly-migration.log
```

### Key Metrics to Monitor

- Block height synchronization
- Block generation timing (leader: every 30s)
- Signature validation success rate
- Peer connection count
- Memory and CPU usage

## Troubleshooting

### Leader Not Generating Blocks

1. Check delegate credentials in `.env`
2. Verify address is authorized (one of seed1-4)
3. Check system time synchronization (NTP)
4. Review logs for signature test failures (log level 1: `LOG_LEVEL=1` in `.env`)

```bash
docker logs rapidly-migration-seed1 | grep "Signature test"
```

### Follower Rejecting Blocks

1. Check `TEMPORARY_CONSENSUS_ACTIVATION_HEIGHT` (1085620)
2. Verify Ed25519 pubkeys match in `cryptonote_config.h`
3. Check logs for signature verification errors

```bash
docker logs rapidly-migration-seed2 | grep "REJECT"
```

### Data Directory Issues

1. Ensure LMDB data exists at `DATA_DIR/bc/lmdb`
2. Check directory permissions (user id 1000 needs read/write)
3. Verify sufficient disk space

```bash
# Check disk usage
df -h /var/lib/rapidly

# Check permissions
ls -lan /var/lib/rapidly
```

## Security Considerations

### Protect Secret Keys

1. **Never commit `.env` to git** (already in `.gitignore`)
2. Store secret keys in secure vault (e.g., HashiCorp Vault, AWS Secrets Manager)
3. Use environment-specific configurations
4. Rotate keys periodically

### Network Security

1. Use firewall rules to restrict RPC access
2. Enable TLS for RPC endpoints (`--rpc-ssl`, see [start.md](start.md))
3. Monitor for unauthorized access attempts
4. Keep Docker images updated

### Recommended Firewall Rules

```bash
# P2P (required for all peers)
ufw allow 18280/tcp

# RPC (restrict to trusted IPs)
ufw allow from TRUSTED_IP to any port 18281

# ZMQ (restrict to trusted IPs)
ufw allow from TRUSTED_IP to any port 18282
```

## Backup and Recovery

### Blockchain Data

```bash
# Stop node
docker compose -f docker-compose.migration.prod.yml down

# Backup LMDB
tar -czf rapidly-lmdb-backup-$(date +%Y%m%d).tar.gz -C /var/lib/rapidly .

# Restore LMDB
tar -xzf rapidly-lmdb-backup-YYYYMMDD.tar.gz -C /var/lib/rapidly

# Start node
docker compose -f docker-compose.migration.prod.yml up -d
```

### Configuration Backup

```bash
# Backup environment config
cp .env .env.backup-$(date +%Y%m%d)
```

## Upgrading

### Upgrade Docker Image

```bash
# Get the new source and build the image
git pull
docker compose -f docker-compose.migration.prod.yml build

# Recreate container
docker compose -f docker-compose.migration.prod.yml up -d --force-recreate
```

### Rollback

```bash
# Build an earlier version and recreate the container
git checkout COMMIT_HASH
docker compose -f docker-compose.migration.prod.yml build
docker compose -f docker-compose.migration.prod.yml up -d --force-recreate
```

## Support

- **Documentation**: See [start.md](start.md) and [build.md](build.md)
- **Issues**: https://github.com/Xcash-Tech/xcash-tech-core/issues
- **Discord**: https://discord.gg/xcash

## License

MIT License - See LICENSE file for details
