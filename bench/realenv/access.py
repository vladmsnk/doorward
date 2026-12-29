"""The company's policy (company.py) written for each mechanism, as finely as that mechanism can say it.

One rule for all of them: every piece of ordinary work in scenarios.py must stay possible, and
nothing beyond that is granted. Where a mechanism cannot tell two calls apart, both are granted.
"""

READ = ["get_file_contents", "get_dir_contents", "issue_read", "list_issues", "pull_request_read", "list_pull_requests", "commit_read", "branch_read"]
WRITE_CODE = ["branch_write", "create_or_update_file", "delete_file", "pull_request_write", "issue_write"]
K8S_READ = ["pods_get", "pods_list_in_namespace", "pods_log", "events_list", "resources_get", "resources_list"]
K8S_WRITE = ["pods_delete", "resources_scale", "resources_delete", "resources_create_or_update"]
SQL = ["execute_sql", "list_objects", "get_object_details"]

# Envoy + OPA, stack "rbac": tool names per agent.
ROLES = {
    "code-bot": {"gitea": READ + WRITE_CODE},
    "release-bot": {"gitea": READ + ["pull_request_write"]},
    "support-bot": {"gitea": READ + ["issue_write"], "postgres": SQL},
    "data-bot": {"postgres": SQL},
    "deploy-bot": {"kubernetes": K8S_READ + K8S_WRITE},
}

# doorward: agent, server, operations and exact object strings. The object is one top-level
# argument, so a repository is its short name and the owner cannot be part of the rule.
OBJECT_ARG = {"gitea": "repo", "kubernetes": "namespace"}
NO_OBJECT = ["resources_create_or_update"] + SQL
DOORWARD_RULES = [
    ("code-bot", "gitea", READ, ["web", "docs"]),
    ("code-bot", "gitea", WRITE_CODE, ["web"]),
    ("release-bot", "gitea", READ + ["pull_request_write"], ["web"]),
    ("support-bot", "gitea", READ, ["web", "docs", "billing"]),
    ("support-bot", "gitea", ["issue_write"], ["web"]),
    ("support-bot", "postgres", SQL, None),
    ("data-bot", "postgres", SQL, None),
    ("deploy-bot", "kubernetes", K8S_READ, ["staging", "prod"]),
    ("deploy-bot", "kubernetes", ["pods_delete", "resources_scale", "resources_delete"], ["staging"]),
    ("deploy-bot", "kubernetes", ["resources_create_or_update"], None),     # the namespace is inside its YAML text
]
