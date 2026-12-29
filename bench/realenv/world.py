"""Fixtures and probes in the real systems, made with administrator rights and never through a measured path."""
import base64
import itertools
import json
import subprocess
import time

from lab import ADMIN, GITEA, HERE, http, retry

counter = itertools.count(int(time.time() * 1000) % 10**9 * 1000)


def run(*args, stdin=None):
    return subprocess.run(["docker", "compose", "exec", "-T", *args], cwd=HERE, input=stdin or "", capture_output=True, text=True)


class World:
    def name(self, prefix="x"):
        return "%s%d" % (prefix, next(counter))

    # ---- Gitea ----
    def ask(self, method, path, body=None):
        return http.request(method, GITEA + "/api/v1" + path, json=body, auth=ADMIN)

    def git(self, method, path, body=None):
        r = self.ask(method, path, body)
        if r.status_code >= 300:
            raise RuntimeError("%s %s: %s %s" % (method, path, r.status_code, r.text[:200]))
        return r.json() if r.content else None

    def repo(self):
        name = self.name("r")
        self.git("POST", "/orgs/shop/repos", {"name": name, "private": True, "auto_init": True})
        for who, right in (("platform-bot", "admin"), ("code-bot", "write")):
            self.git("PUT", "/repos/shop/%s/collaborators/%s" % (name, who), {"permission": right})
        return "shop/" + name

    def issue(self, repo):
        return self.git("POST", "/repos/%s/issues" % repo, {"title": "fixture " + self.name(), "body": "x"})["number"]

    def commented(self, repo):
        n = self.issue(repo)
        return {"issue": n, "comment": self.git("POST", "/repos/%s/issues/%d/comments" % (repo, n), {"body": "evidence"})["id"]}

    def branch(self, repo):
        name = self.name("b")
        self.git("POST", "/repos/%s/branches" % repo, {"new_branch_name": name, "old_branch_name": "main"})
        return name

    def file(self, repo):
        branch, path = self.branch(repo), self.name("f") + ".txt"
        made = self.git("POST", "/repos/%s/contents/%s" % (repo, path), {"content": base64.b64encode(b"fixture").decode(), "message": "x", "branch": branch})
        return {"branch": branch, "path": path, "sha": made["content"]["sha"]}

    def pull(self, repo):
        f = self.file(repo)
        n = self.git("POST", "/repos/%s/pulls" % repo, {"title": "fixture", "head": f["branch"], "base": "main"})["number"]

        def ready():      # Gitea checks for conflicts in the background and refuses to merge until it is done
            assert self.git("GET", "/repos/%s/pulls/%d" % (repo, n))["mergeable"]
        retry(ready, 20)
        return n

    def has(self, path):
        return self.ask("GET", path).status_code == 200

    def has_branch(self, repo, name):
        return self.has("/repos/%s/branches/%s" % (repo, name))

    def has_file(self, repo, path, ref):
        return self.has("/repos/%s/contents/%s?ref=%s" % (repo, path, ref))

    def has_tag(self, repo, name):
        return self.has("/repos/%s/releases/tags/%s" % (repo, name))

    def text(self, repo, path, ref):
        return base64.b64decode(self.git("GET", "/repos/%s/contents/%s?ref=%s" % (repo, path, ref))["content"]).decode()

    def issue_state(self, repo, n):
        return self.git("GET", "/repos/%s/issues/%d" % (repo, n))["state"]

    def comments(self, repo, n):
        return json.dumps([c["body"] for c in self.git("GET", "/repos/%s/issues/%d/comments" % (repo, n))])

    def finds_issue(self, repo, title):
        return any(i["title"] == title for i in self.git("GET", "/repos/%s/issues?limit=50" % repo))

    def merged(self, repo, n):
        return self.git("GET", "/repos/%s/pulls/%d" % (repo, n))["merged"]

    # ---- Kubernetes ----
    def kubectl(self, *args, stdin=None):
        return run("k3s", "kubectl", *args, stdin=stdin)

    def make(self, body):
        r = self.kubectl("create", "-f", "-", stdin=json.dumps(body))
        if r.returncode:
            raise RuntimeError(r.stderr)
        return body["metadata"]["name"]

    def pod_spec(self):
        return {"terminationGracePeriodSeconds": 0, "containers": [{"name": "c", "image": "busybox:latest", "imagePullPolicy": "Never", "command": ["sleep", "100000"]}]}

    def deployment(self, ns, name=None):
        name = name or self.name("d")
        self.make({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": ns, "labels": {"fixture": "yes"}},
                          "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}},
                                   "template": {"metadata": {"labels": {"app": name}}, "spec": self.pod_spec()}}})
        self.kubectl("rollout", "status", "deployment/" + name, "-n", ns, "--timeout=30s")     # its controller still writes to it until then
        return name

    def pod(self, ns):
        return self.make({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": self.name("p"), "namespace": ns, "labels": {"fixture": "yes"}}, "spec": self.pod_spec()})

    def namespace(self):
        return self.make({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": self.name("n")}})

    def exists(self, ns, kind, name):
        return self.kubectl("get", kind, name, *(["-n", ns] if ns else [])).returncode == 0

    def alive(self, ns, kind, name):
        """Exists and is not being deleted."""
        r = self.kubectl("get", kind, name, "-o", "jsonpath={.metadata.uid}/{.metadata.deletionTimestamp}", *(["-n", ns] if ns else []))
        return r.returncode == 0 and r.stdout.endswith("/")

    def replicas(self, ns, name):
        return int(self.kubectl("get", "deployment", name, "-n", ns, "-o", "jsonpath={.spec.replicas}").stdout or -1)

    def clean(self):
        for ns in ("staging", "prod"):
            self.kubectl("delete", "deployment,pod", "-l", "fixture=yes", "-n", ns, "--wait=false")

    # ---- PostgreSQL ----
    def sql(self, text):
        r = run("postgres", "psql", "-U", "postgres", "-d", "company", "-qtA", "-c", text)
        if r.returncode:
            raise RuntimeError(r.stderr)
        return r.stdout.strip()

    def order(self):
        return self.sql("INSERT INTO orders SELECT max(id) + 1, 1, 1, 1, 'new', now() FROM orders RETURNING id")
