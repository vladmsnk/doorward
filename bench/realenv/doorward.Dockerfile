# The gateway as built from the pinned commit by up.sh.
FROM scratch
COPY doorward /doorward
ENTRYPOINT ["/doorward"]
