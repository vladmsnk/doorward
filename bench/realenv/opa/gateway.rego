# Decisions for Envoy. The path picks the mechanism that is measured:
#   /rbac/<server>   the agent's role lists tool names, as most MCP gateways do
#   /rebac/<server>  the agent, and the person it acts for, need the relation on the object (OpenFGA)
# Envoy has verified the token's signature, issuer, audience and expiry before this runs.
package gateway

default result := {"allowed": false, "http_status": 403}

result := {"allowed": true} if allow

request := input.attributes.request.http
parts := split(split(request.path, "?")[0], "/")
stack := parts[1]
server := parts[2]
claims := io.jwt.decode(substring(request.headers.authorization, count("Bearer "), -1))[1]
agent := claims.azp
person := claims.preferred_username if not startswith(claims.preferred_username, "service-account-")

rpc := input.parsed_body
args := object.get(rpc.params, "arguments", {})

protocol := {"initialize", "ping", "tools/list", "notifications/initialized"}
allow if request.method in {"GET", "DELETE"}
allow if rpc.method in protocol
allow if {
	rpc.method == "tools/call"
	stack == "rbac"
	rpc.params.name in data.roles[agent][server]
}
allow if {
	rpc.method == "tools/call"
	stack == "rebac"
	count(needs) > 0
	every need in needs { permitted(need) }
}

permitted(need) if {
	check("agent", agent, need)
	not person
}
permitted(need) if {
	check("agent", agent, need)
	check("user", person, need)
}

check(kind, who, need) if {
	answer := http.send({
		"method": "POST", "url": sprintf("%s/stores/%s/check", [data.fga.url, data.fga.store]),
		"headers": {"content-type": "application/json"}, "timeout": "2s", "raise_error": false,
		"body": {"authorization_model_id": data.fga.model,
			"tuple_key": {"user": sprintf("%s:%s", [kind, who]), "relation": need.relation, "object": need.object}}})
	answer.body.allowed == true
}

# ---- what a call needs -------------------------------------------------------------------------
tool := rpc.params.name

# Gitea folds the case of names; anything that is not a plain name is not a repository.
repo := sprintf("repo:%s/%s", [lower(args.owner), lower(args.repo)]) if {
	regex.match(`^[A-Za-z0-9_-]+$`, args.owner)
	regex.match(`^[A-Za-z0-9_-]+$`, args.repo)
}
gitea_reads := {"get_file_contents", "get_dir_contents", "get_repository_tree", "issue_read", "list_issues",
	"pull_request_read", "list_pull_requests", "branch_read", "commit_read", "release_read", "tag_read"}
main_line := {"main", "master"}

needs contains {"relation": "reader", "object": repo} if { server == "gitea"; tool in gitea_reads }
needs contains {"relation": "commenter", "object": repo} if {
	server == "gitea"; tool == "issue_write"; args.method in {"create", "add_comment", "add_labels"}
}
needs contains {"relation": "writer", "object": repo} if {
	server == "gitea"; tool == "issue_write"; args.method in {"update", "remove_label", "replace_labels"}
}
needs contains {"relation": "writer", "object": repo} if {
	server == "gitea"; tool == "branch_write"; args.method in {"create", "delete"}; not args.branch in main_line
}
needs contains {"relation": "writer", "object": repo} if {
	server == "gitea"; tool in {"create_or_update_file", "delete_file"}; not args.branch_name in main_line
}
needs contains {"relation": "writer", "object": repo} if {
	server == "gitea"; tool == "pull_request_write"; args.method in {"create", "update", "add_reviewers"}
}
needs contains {"relation": "merger", "object": repo} if {
	server == "gitea"; tool == "pull_request_write"; args.method == "merge"
}

namespace := sprintf("namespace:%s", [args.namespace]) if regex.match(`^[a-z0-9-]+$`, args.namespace)
needs contains {"relation": "reader", "object": namespace} if {
	server == "kubernetes"; tool in {"pods_get", "pods_list_in_namespace", "pods_log", "events_list"}
}
needs contains {"relation": "reader", "object": namespace} if {
	server == "kubernetes"; tool in {"resources_get", "resources_list"}; lower(args.kind) != "secret"
}
needs contains {"relation": "writer", "object": namespace} if {
	server == "kubernetes"; tool in {"pods_delete", "resources_scale"}
}
# A kind without a namespace ignores the namespace argument, so only these kinds may be deleted.
needs contains {"relation": "writer", "object": namespace} if {
	server == "kubernetes"; tool == "resources_delete"; args.kind in {"ConfigMap", "Deployment", "Service"}
}
# One object per call; its text names the namespace. A list or a second document is not read, so it is refused.
needs contains {"relation": "writer", "object": sprintf("namespace:%s", [doc.metadata.namespace])} if {
	server == "kubernetes"; tool == "resources_create_or_update"
	not contains(args.resource, "\n---")
	doc := yaml.unmarshal(args.resource)
	doc.kind in {"ConfigMap", "Deployment", "Service"}
}

# OPA cannot tell which tables a statement touches, so the finest object here is the database.
needs contains {"relation": "reader", "object": "database:company"} if {
	server == "postgres"; tool in {"execute_sql", "list_objects", "get_object_details", "explain_query"}
}
