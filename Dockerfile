# Builds on the host platform and cross-compiles for the target, so multi-arch
# builds don't run the Go toolchain under emulation. The binary has no cgo, so
# it runs on a static base image.
# Images come from mirror.gcr.io, Google's cache of Docker Hub, which doesn't
# rate-limit GitHub's runners; both are pinned by digest, which Dependabot updates.
FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build

# Build with the toolchain go.mod names, not whichever 1.27 the image has.
ENV GOTOOLCHAIN=auto

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
COPY go.mod go.sum go.work ./
COPY v3/go.mod v3/go.sum ./v3/
RUN go mod download && cd v3 && go mod download

COPY . .
RUN go run mage.go releaseBin "${TARGETOS}-${TARGETARCH}" \
    && mkdir /out \
    && cp bin/*_"${TARGETOS}-${TARGETARCH}"/* /out/ \
    && ln -s gloauth /out/glauth

# Runs as root: it binds ports below 1024 and the unix backend reads shadow.
FROM gcr.io/distroless/static-debian13@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a

LABEL org.opencontainers.image.title="gloauth" \
      org.opencontainers.image.description="An LDAP server with config, SQL, LDAP proxy and Unix account backends, and a light OpenID Connect provider" \
      org.opencontainers.image.licenses="MIT"

# /bin/glauth is kept for deployments from before the rename.
COPY --from=build /out/ /bin/
COPY docker-default.cfg /config/config.cfg

EXPOSE 389 636 5555 8080

ENTRYPOINT ["/bin/gloauth"]
CMD ["-c", "/config/config.cfg"]
