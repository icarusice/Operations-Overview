# ssh-security-dashboard

Linux SSH log analysis dashboard scaffold.

## Tech Stack

- Python 3.12
- Flask
- Bootstrap 5
- Chart.js
- nginx
- Docker Compose

## Project Layout

```text
ssh-security-dashboard/
  app/
    __init__.py
    config.py
    routes.py
    templates/
      base.html
      dashboard.html
    static/
      css/dashboard.css
      js/dashboard.js
      img/.gitkeep
  logs/
    .gitkeep
  nginx/
    default.conf
  tests/
    .gitkeep
  docker-compose.yml
  Dockerfile
  requirements.txt
  run.py
```

## Docker

Place an `auth.log` file at `logs/auth.log`, then start the stack:

```bash
docker compose up --build
```

Open:

```text
http://localhost:8080
```

Business logic for parsing `auth.log` is intentionally not implemented yet.
