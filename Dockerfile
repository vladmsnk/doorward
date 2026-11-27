FROM golang:1.26 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/doorward ./cmd/doorward \
 && CGO_ENABLED=0 go build -trimpath -o /out/demo-idp ./cmd/demo-idp \
 && CGO_ENABLED=0 go build -trimpath -o /out/demo-jenkins ./cmd/demo-jenkins \
 && cd verify && CGO_ENABLED=0 go build -trimpath -o /out/doorward-verify .

# No shell, no package manager, not root.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
COPY profiles /profiles
ENTRYPOINT ["/usr/local/bin/doorward"]
