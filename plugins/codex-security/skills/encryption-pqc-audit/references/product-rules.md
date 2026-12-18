# When the setting alone is misleading

Use the rule for the actual release, driver, provider and connection leg. These examples were checked on December 13, 2026. Cite the linked manual and the deciding setting. Separate documented behavior from evidence of a deployed session. For another product or release, [verify the applicable provision](guidance.md#current-or-offline) before relying on an analogy.

## Certificate verification

- [Microsoft JDBC Driver for SQL Server](https://learn.microsoft.com/en-us/sql/connect/jdbc/understanding-ssl-support), encryption support table. On supported TDS 8.0 connections, `encrypt=strict` treats `trustServerCertificate` as false even if set to true. A configured `serverCertificate` requires an exact match. With `encrypt=true` instead, `trustServerCertificate=true` skips server certificate validation.
- [PostgreSQL 17 libpq §32.19.1](https://www.postgresql.org/docs/17/libpq-ssl.html). With a root CA file, `sslmode=require` behaves like `verify-ca` for compatibility. Use `verify-full` for explicit server name checks.
- [libcurl HTTPS proxy verification](https://curl.se/libcurl/c/CURLOPT_PROXY_SSL_VERIFYPEER.html). `CURLOPT_PROXY_SSL_VERIFYPEER` controls chain verification. `CURLOPT_PROXY_SSL_VERIFYHOST` checks the name independently. Trace the origin's settings separately.
- [AWS Network Load Balancer TLS target groups](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-target-groups.html). The load balancer uses TLS to the target without validating its certificate. Even expired or self-signed certificates can be used.
- [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html) requires matching a DNS service identity against a `dNSName` subject alternative name. Common Name fallback is prohibited under this standard. Verify what a legacy client actually enforces.

## Encryption and migration

- [AWS KMS hybrid TLS](https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html). Check `tlsDetails.keyExchange` on the matching CloudTrail event, for example `X25519MLKEM768`. A TLS version, cipher or SDK capability alone cannot identify the group. Limit credit to that call.
- [AWS KMS rotation](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html) changes key material without rotating generated data keys or re-encrypting protected data. Check historical ciphertext separately.
- [Kubernetes storage encryption](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/). The first provider for the matching resource controls new writes. `identity` first means plaintext at this layer. Later providers can read older formats. Check rewrite history before inferring coverage.
- [Redis Open Source TLS](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/). `tls-port` adds a listener. `port 0` disables the plaintext TCP listener. Check replication and cluster links separately.
