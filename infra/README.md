# `@watchtower/infra`

Infrastructure definitions (`docker-compose.yml`), PostgreSQL SQL migrations, and the migration runner.

## Commands

- Start Docker services: `npm run dev:infra`
- Apply migrations: `npm run migrate:up -w @watchtower/infra`
- Revert latest migration: `npm run migrate:down -w @watchtower/infra`
- Run tests: `npm test -w @watchtower/infra`
- Run sandbox (applies and reverts migration 001 on real Postgres): `npm run sandbox -w @watchtower/infra`
