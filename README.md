# ATCSDL — HR Portal Lab

HR Portal is a Flask and PostgreSQL lab containing a vulnerability chain from **Anonymous (unauthenticated access) to Remote Code Execution (RCE)**. All lab data is synthetic.

## Requirements

- Git and a GitHub account with access to this repository.
- Docker Desktop or Docker Engine with Docker Compose v2. Use Linux containers on Docker Desktop.
- Docker must be running, with an internet connection available to download images and install dependencies during the first build.
- Ports `5000` and `55432` must be available on your machine.

## Local Setup

### 1. Download the source

```bash
git clone https://github.com/nguyennt06/ATCSDL.git
cd ATCSDL
```

If you downloaded the source as a ZIP file, extract it and open a terminal in the directory containing `compose.yaml`.

### 2. Create the configuration

Create a file named `.env` next to `compose.yaml` with the following content. Replace the example value with your own lab password.

```dotenv
POSTGRES_PASSWORD=ReplaceWithYourOwnLabPassword
```

The remaining settings are generated automatically when the containers start.

### 3. Build and start the target

```bash
docker compose up -d --build
```

The first run downloads the images, builds the application, initializes PostgreSQL, and seeds the sample data. Check the container status and follow the startup logs with these commands.

```bash
docker compose ps
docker compose logs -f web
```

Once the logs show that Gunicorn has started, press `Ctrl+C` to stop following the logs. The containers continue running.

### 4. Open the target

Open **http://127.0.0.1:5000** in your browser.

The test account username is `test`. Retrieve its automatically generated password with the following command.

```bash
docker compose exec web cat /app/demo_accounts.local.md
```

Check the lab database configuration with the following command.

```bash
docker compose exec web python -m labctl check
```

## Stop and Start Again

Stop the target while preserving the PostgreSQL data.

```bash
docker compose down
```

Start the target again.

```bash
docker compose up -d
```

## Reset the Lab

The following commands delete the existing PostgreSQL volume and recreate the lab with fresh sample data.

```bash
docker compose down -v
docker compose up -d --build
```
