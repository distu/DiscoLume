#!/bin/sh
exec /usr/bin/python3 -I - "$@" <<'PY'
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import sys
import time

MAX_BODY = 8 * 1024 * 1024
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
ID = re.compile(r"[0-9a-f]{64}\Z")
DB = re.compile(
    r"postgres|postgis|mysql|mariadb|percona|mongo|redis|valkey|cassandra|couchbase|couchdb|"
    r"cockroach|clickhouse|timescale|mssql|sqlserver|oracle|db2|neo4j|influxdb|etcd|dynamodb|"
    r"scylla|sqlite|memcached|elasticsearch|opensearch|qdrant|milvus|weaviate|supabase|database"
    r"|/var/lib/(sql|db)|(^|[_/])db([_/.-]|$)",
    re.IGNORECASE,
)


class CaptureError(ValueError):
    pass


def locate_socket(argument):
    root = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
    path = Path(argument)
    if not path.is_absolute() or str(path) != argument:
        raise CaptureError("use o caminho absoluto e canônico do socket")

    if path == root / ".docker/run/docker.sock":
        source = "Docker Desktop"
    else:
        if root not in path.parents:
            raise CaptureError("socket fora dos caminhos locais aceitos")
        relative = path.relative_to(root).parts
        if (len(relative) != 3 or relative[0] != ".colima" or relative[2] != "docker.sock"
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", relative[1])):
            raise CaptureError("socket fora dos caminhos locais aceitos")
        source = "Colima"
    if path.resolve(strict=True) != path:
        raise CaptureError("links simbólicos não são aceitos no caminho do socket")
    details = path.lstat()
    if not stat.S_ISSOCK(details.st_mode) or details.st_uid != os.getuid():
        raise CaptureError("o caminho deve apontar para um socket Unix do usuário atual")
    return path, source, (details.st_dev, details.st_ino)


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, identity, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path
        self.identity = identity

    def connect(self):
        details = self.path.lstat()
        if (details.st_dev, details.st_ino) != self.identity or self.path.resolve(strict=True) != self.path:
            raise CaptureError("o socket mudou durante a captura")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(os.fspath(self.path))


def fetch(path, identity, endpoint, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise CaptureError("a captura excedeu cinco minutos")
    connection = UnixHTTP(path, identity, min(10, remaining))
    try:
        connection.request("GET", "/v1.44" + endpoint, headers={"Connection": "close"})
        with connection.getresponse() as response:
            if response.status != 200:
                raise CaptureError(f"Docker respondeu HTTP {response.status}")
            payload = response.read(MAX_BODY + 1)
        if len(payload) > MAX_BODY:
            raise CaptureError("a resposta do Docker excedeu 8 MiB")
        return json.loads(payload)
    finally:
        connection.close()


def items(value):
    if not isinstance(value, list):
        raise CaptureError("o daemon retornou uma lista inválida")
    return value


def strings(value):
    if value is None:
        return []
    values = items(value)
    if not all(isinstance(item, str) for item in values):
        raise CaptureError("o daemon retornou metadados inválidos")
    return values


def tags(value):
    return sorted(set(strings(value)) - {"<none>:<none>"})


def digests(value):
    return sorted(set(strings(value)) - {"<none>@<none>"})


def require_digest(value):
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise CaptureError("o daemon retornou um digest inválido")
    return value


def current_snapshot(get):
    images = {}
    for image in items(get("/images/json?all=true&digests=true")):
        identity = require_digest(image["Id"])
        if identity in images:
            raise CaptureError("o daemon retornou imagens com IDs repetidos")
        size = image["Size"]
        if type(size) is not int or size < 0:
            raise CaptureError("o daemon retornou tamanho de imagem inválido")
        images[identity] = (tags(image["RepoTags"]), digests(image["RepoDigests"]), size)
    dangling = {require_digest(image["Id"]) for image in items(
        get("/images/json?filters=%7B%22dangling%22%3A%5B%22true%22%5D%7D")
    )}
    containers = {}
    for container in items(get("/containers/json?all=true")):
        identity = container["Id"]
        if not isinstance(identity, str) or not ID.fullmatch(identity) or identity in containers:
            raise CaptureError("o daemon retornou IDs de contêiner inconsistentes")
        containers[identity] = require_digest(container["ImageID"])
    if not dangling <= images.keys() or not set(containers.values()) <= images.keys():
        raise CaptureError("o daemon retornou referências fora da lista de imagens")
    if len(images) > 10_000 or len(containers) > 50_000:
        raise CaptureError("o daemon excedeu o limite de itens do inventário")
    return images, dangling, containers


def database_hint(config):
    # Project only a boolean. Raw product metadata can contain credentials.
    env_names = [item.partition("=")[0] for item in strings(config.get("Env"))]
    texts = env_names + strings(config.get("Entrypoint")) + strings(config.get("Cmd"))
    for field in ("Labels", "Volumes"):
        values = config.get(field)
        if values is not None:
            if not isinstance(values, dict):
                raise CaptureError("o daemon retornou configuração de imagem inválida")
            texts.extend(values)
            if field == "Labels":
                texts.extend(value for value in values.values() if isinstance(value, str))
    healthcheck = config.get("Healthcheck")
    if healthcheck is not None:
        texts.extend(strings(healthcheck.get("Test")))
    return any(DB.search(text) for text in texts)


def capture(path, source, identity):
    started = time.time()
    deadline = time.monotonic() + 300

    def get(endpoint):
        return fetch(path, identity, endpoint, deadline)

    daemon = get("/info").get("ID")
    if not isinstance(daemon, str) or not daemon:
        raise CaptureError("não foi possível identificar a instância Docker")
    images, dangling, containers = current_snapshot(get)
    details = []
    for image_id, (names, repo_digests, size) in sorted(images.items()):
        inspect = get("/images/" + image_id + "/json")
        if (inspect["Id"] != image_id or tags(inspect.get("RepoTags")) != names
                or digests(inspect.get("RepoDigests")) != repo_digests or inspect["Size"] != size):
            raise CaptureError("a lista e os metadados de imagem divergiram durante a captura")
        rootfs = inspect.get("RootFS")
        config = inspect.get("Config")
        metadata_complete = isinstance(rootfs, dict) and rootfs.get("Type") == "layers" and isinstance(config, dict)
        layers = [require_digest(layer) for layer in strings(rootfs.get("Layers"))] if metadata_complete else []
        if image_id in dangling and names:
            raise CaptureError("o daemon retornou uma imagem dangling com tags")
        parent = inspect.get("Parent")
        details.append({
            "id": image_id, "names": names, "repoDigests": repo_digests, "sizeBytes": size,
            "isDangling": image_id in dangling, "parentID": require_digest(parent) if parent else None,
            "layers": layers, "metadataComplete": metadata_complete,
            "databaseHint": database_hint(config) if isinstance(config, dict) else False,
        })
    if current_snapshot(get) != (images, dangling, containers) or get("/info").get("ID") != daemon:
        raise CaptureError("o inventário do Docker mudou durante a captura")
    return {
        "version": 1, "captureStarted": started, "capturedAt": time.time(),
        "source": source, "complete": all(image["metadataComplete"] for image in details),
        "images": details, "containers": [
            {"id": container, "imageID": image} for container, image in sorted(containers.items())
        ],
    }


def main():
    if len(sys.argv) != 3 or sys.argv[1] != "--local-socket":
        print("Uso: export-docker-inventory.sh --local-socket CAMINHO_ABSOLUTO > inventario.json", file=sys.stderr)
        return 2
    try:
        report = capture(*locate_socket(sys.argv[2]))
        data = json.dumps(report, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n"
        if len(data) > MAX_BODY:
            raise CaptureError("o inventário excedeu 8 MiB")
        sys.stdout.write(data)
    except ConnectionRefusedError:
        print("Inventário não gerado: o socket não aceitou a conexão. Confira se a instância local está ativa.", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException) as error:
        # Error bodies and low-level exception data may include private Docker metadata.
        diagnostic = str(error) if isinstance(error, CaptureError) else (
            "falha ao consultar o socket ou interpretar os metadados do Docker"
        )
        print(f"Inventário não gerado: {diagnostic}.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY
