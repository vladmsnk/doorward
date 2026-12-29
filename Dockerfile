FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY . .
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH
RUN go build -trimpath -ldflags "-X main.version=$VERSION" -o /out/doorward ./cmd/doorward \
 && (cd verify && go build -trimpath -o /out/doorward-verify .)
RUN go build -trimpath -o /demo/demo-idp ./cmd/demo-idp \
 && go build -trimpath -o /demo/demo-ci ./cmd/demo-ci

# No shell, no package manager, not root.
FROM gcr.io/distroless/static-debian12:nonroot AS doorward
COPY --from=build /out/ /usr/local/bin/
COPY profiles /profiles
ENTRYPOINT ["/usr/local/bin/doorward"]

# compose.yaml only: with the toy identity provider and CI server.
FROM doorward AS demo
COPY --from=build /demo/ /usr/local/bin/

# The default target is the product.
FROM doorward
