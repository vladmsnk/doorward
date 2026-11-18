FROM golang:1.26 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/doorward ./cmd/doorward \
 && CGO_ENABLED=0 go build -trimpath -o /out/demo-invoices ./cmd/demo-invoices \
 && mkdir /out/data

# No shell, no package manager, not root.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/doorward /out/demo-invoices /usr/local/bin/
# A volume mounted here starts out owned by the user doorward runs as.
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENTRYPOINT ["/usr/local/bin/doorward"]
