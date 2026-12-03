# config — Show, initialize or edit the configuration

## Synopsis

      warden config path
      warden config show
      warden config init [--force]
      warden config set <key> <value>

## Options

      --force    Overwrite an existing config file on init

## Keys

      language, listen, region, database, sync_interval, request_timeout,
      max_feed_bytes, concurrency, proxy, api.token, feeds.abusech_auth_key,
      enrichment.shodan_internetdb, enrichment.threatbook_key,
      enrichment.fofa_email, enrichment.fofa_key, logging.level, logging.format

Secrets are always redacted in `config show`; supply them through environment
variables in production (see the configuration manual).
