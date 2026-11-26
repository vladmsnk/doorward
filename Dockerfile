FROM golang:1.26 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/doorward ./cmd/doorward

# No shell, no package manager, not root.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/doorward /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/doorward"]
