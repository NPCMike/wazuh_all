# Endpoints

## Primary Attack Surface

```text
SSH
Host: EdgeX Host VM IP
Port: 22/tcp
Purpose: controlled brute-force experiment
```

The attacker should target SSH first. MQTT flooding is not the current primary scenario.

## EdgeX Secure Compose Ports

The official secure `docker-compose.yml` publishes many service ports to `127.0.0.1`. They should remain local for this study.

Important ports:

```text
Core Data:              127.0.0.1:59880
Core Metadata:          127.0.0.1:59881
Core Command:           127.0.0.1:59882
Core Keeper:            127.0.0.1:59890
MQTT Broker:            127.0.0.1:1883
Security Proxy Auth:    127.0.0.1:59842
Secret Store:           127.0.0.1:8200
Rules Engine:           127.0.0.1:59720
Device Virtual:         127.0.0.1:59900
Device REST:            127.0.0.1:59986
Nginx Gateway:          8443/tcp
EdgeX UI:               4000/tcp
Postgres:               127.0.0.1:5432
```

## Internal Service Names

Inside the Docker network, services use Docker DNS names:

```text
edgex-core-data
edgex-core-metadata
edgex-core-command
edgex-core-keeper
edgex-mqtt-broker
edgex-secret-store
edgex-nginx
edgex-ui-go
```

## Access Policy

| Endpoint | Exposure | Reason |
| --- | --- | --- |
| SSH :22 | Lab network only | Attack entry point |
| MQTT :1883 | Localhost | Internal message bus |
| Core Data :59880 | Localhost | Internal EdgeX service |
| Core Metadata :59881 | Localhost | Internal EdgeX service |
| Core Command :59882 | Localhost | Internal EdgeX service |
| Nginx :8443 | Management only | Authenticated gateway |
| UI :4000 | Management only | Operator interface |
| Wazuh Agent -> Manager | Outbound to Wazuh VM | Log forwarding |

## Future Wazuh Endpoint

Planned:

```text
Wazuh Manager VM
  1514/tcp or udp: agent event ingestion
  1515/tcp: agent enrollment
  55000/tcp: Wazuh API
  443/tcp: dashboard, if deployed
```

Exact ports depend on the Wazuh deployment method. Keep the Wazuh manager on a management or monitoring network, not the attacker network.
