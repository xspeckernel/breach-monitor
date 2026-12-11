# Breach Monitor

Data breach monitoring and alerting for emails, domains, and usernames.

## Features

- **Multiple Sources** - HaveIBeenPwned, custom breach databases
- **Continuous Monitoring** - Cron-based scheduled checks
- **Webhook Notifications** - Real-time alerts via HTTP webhooks
- **Local Index** - Bleve search index for fast lookups
- **CLI Management** - Add/remove/list targets

## Installation

```bash
go install github.com/username/breach-monitor@latest
```

Or build from source:

```bash
git clone https://github.com/username/breach-monitor
cd breach-monitor
go build
```

## Usage

```bash
# Add targets
breach-monitor add user@example.com
breach-monitor add example.com
breach-monitor add johndoe

# List targets
breach-monitor list

# Check all targets
breach-monitor check

# Run daemon
breach-monitor daemon

# Import HIBP data
breach-monitor import breaches.json
```

## Configuration

```yaml
data_dir: "./data"
sources: ["hibp"]
interval: "24h"
api_keys:
  hibp: "your-api-key"
webhook: "https://your-webhook.example.com/alerts"
severity: "high"
```

## License

MIT
