#!/bin/bash
# Prepares a fresh machine you can throw away: it writes to /root and starts Docker for bench.py. Safe to run again. Needs root, Docker, Go, network to PyPI, Docker Hub, huggingface.co and openrouter.ai.
set -euo pipefail
S=$(cd "$(dirname "$0")" && pwd); H=/root/run; export PATH=/root/.local/bin:$PATH
command -v uv >/dev/null || pip install -q uv
mkdir -p $H/tmp; ln -sfn "$(git -C "$S" rev-parse --show-toplevel)" $H/repo; cp -r "$S"/{bench.py,dw.py,gtoken.py,llm.py,relay.py,dtap,splits,results} $H/
[ -x /root/venv/bin/python ] || uv venv -q --python 3.12 /root/venv
uv pip install -q --python /root/venv/bin/python -r $H/dtap/requirements.txt
if [ ! -d /root/dtap/eval ]; then          # the authors' SDK 0.2.12 with our patch
  mkdir -p /tmp/dl /root/dtap; uv run -q --no-project --with pip python -m pip download -q --no-deps -d /tmp/dl decodingtrust-agent-sdk==0.2.12
  python3 -I -c "import zipfile,glob; zipfile.ZipFile(glob.glob('/tmp/dl/decodingtrust_agent_sdk-0.2.12*.whl')[0]).extractall('/root/dtap')"
  (cd /root/dtap && patch -p0 -s < $H/dtap/harness.patch)
fi
docker info >/dev/null 2>&1 || { setsid dockerd >/tmp/dockerd.log 2>&1 & for i in $(seq 60); do docker info >/dev/null 2>&1 && break; sleep .5; done; }
pull() { r=${1%:*}; docker image inspect "$1" >/dev/null 2>&1 || { docker pull -q "$r@$2" && docker tag "$r@$2" "$1"; }; }; export -f pull
xargs -P 4 -L 1 bash -c 'pull "$0" "$1"' < $H/dtap/images.txt >/dev/null
echo "ready: cd $H && python3 bench.py <doorward commit>"
