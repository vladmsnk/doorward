"""The company's policy for a doorward that has roles: doorward's own ready-made profiles, filled in with
who may do it (company.py). "-" is the agent on its own. No rule here is written by hand."""
GRANTS = [
    ("code-bot", "gitea", "contributor", ["shop/web"], ["anna", "boris", "-"]),
    ("code-bot", "gitea", "reader", ["shop/docs"], ["anna", "boris", "carla", "-"]),
    ("release-bot", "gitea", "merger", ["shop/web"], ["anna", "-"]),
    ("support-bot", "gitea", "commenter", ["shop/web"], ["anna", "boris", "carla", "-"]),
    ("support-bot", "gitea", "reader", ["shop/docs"], ["anna", "boris", "carla", "-"]),
    ("support-bot", "gitea", "reader", ["shop/billing"], ["anna"]),
    ("support-bot", "postgres", "reader", ["public/orders", "public/products", "public/customers"], ["anna", "carla", "-"]),
    ("data-bot", "postgres", "reader", ["public/orders", "public/products"], ["anna", "carla", "-"]),
    ("deploy-bot", "kubernetes", "operator", ["staging"], ["dana", "-"]),
    ("deploy-bot", "kubernetes", "viewer", ["prod"], ["dana", "-"]),
]
