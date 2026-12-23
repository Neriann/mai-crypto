#!/usr/bin/env bash
# Sourced by the demos. Each run owns a uniquely named disposable schema.
demo_start_database() {
  : "${TEST_DATABASE_URL:?Set TEST_DATABASE_URL to the dedicated PostgreSQL test database}"
  local db
  db=$(psql -X -v ON_ERROR_STOP=1 -At --dbname "$TEST_DATABASE_URL" -c 'SELECT current_database()')
  if [[ "$db" != *_test ]]; then
    echo 'Для демонстрации нужна отдельная база с именем, оканчивающимся на _test.' >&2
    return 1
  fi
  local schema
  schema=$(python3 -c 'import secrets; print("demo_" + secrets.token_hex(16))')
  psql -X -v ON_ERROR_STOP=1 --dbname "$TEST_DATABASE_URL" -q -c "CREATE SCHEMA $schema"
  demo_schema=$schema
  DATABASE_URL=$(python3 - "$demo_schema" <<'PY'
import os
import sys
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

url = urlsplit(os.environ["TEST_DATABASE_URL"])
options = dict(parse_qsl(url.query, keep_blank_values=True))
options["search_path"] = sys.argv[1]
print(urlunsplit(url._replace(query=urlencode(options))))
PY
  )
  export DATABASE_URL
}

demo_stop_database() {
  if [[ -n "${demo_schema:-}" ]]; then
    psql -X -v ON_ERROR_STOP=1 --dbname "$TEST_DATABASE_URL" -q -c "DROP SCHEMA $demo_schema CASCADE" >/dev/null
  fi
}
