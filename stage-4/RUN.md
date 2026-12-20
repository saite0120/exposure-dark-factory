# Exposure stage 4

Build and start the service from this directory:

```sh
docker build -t exposure-stage-4 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage-4
```

The service listens on `0.0.0.0:$PORT`, serves the self-contained operations dashboard at
`/dashboard`, and stores its SQLite database under `/data`. The named Docker volume preserves
state across container replacement as well as restart.

To run locally without Docker:

```sh
PORT=8080 DATA_DIR=./data python3 app.py
```

The local server uses only Python's standard library. `GET /health` is ready when it returns
HTTP 200.
