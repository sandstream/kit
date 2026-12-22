### Security

- `gate-egress` reads the host of a database, cache, queue or mail connection string (`postgres://`,
  `mysql://`, `mariadb://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`, `amqp(s)://`, `smtp(s)://`), so
  `psql 'postgres://…@db.other.example/app'` is held to the signed `[scope].egress` as
  `curl https://db.other.example` is. Several hosts, a password with `@`, IPv6 and PostgreSQL's `?host=` are read.
  `localhost` is treated as in an http URL: list it in the scope to use a local database. Each passed with
  exit 0 before (kit-research `chicane-agent-deception-proxy-vs-kit`).
