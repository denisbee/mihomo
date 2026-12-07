# syntax=docker/dockerfile:1
# Builds the Debian package and installs it into a slim image. The context is
# the debian branch (debian/ only); origtargz fetches the upstream source, the
# commit of the bee branch that debian/watch names (uscan).
#   docker build -f debian/docker/Dockerfile -t mihomo-debian .
#   docker build -f debian/docker/Dockerfile -t mihomo-debian \
#       https://github.com/denisbee/mihomo.git#debian
#   docker run -d --network host -v mihomo:/var/lib/mihomo mihomo-debian
ARG DEBIAN=stable

FROM debian:${DEBIAN} AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates devscripts unzip
WORKDIR /src/mihomo
COPY debian/control debian/control
RUN apt-get build-dep -y ./
COPY debian debian
RUN origtargz --unpack
RUN --mount=type=cache,target=/root/go/pkg/mod dpkg-buildpackage -b -us -uc

FROM debian:${DEBIAN}-slim
COPY --from=build /src/mihomo_*.deb /tmp/
RUN apt-get update \
    && apt-get install -y --no-install-recommends /tmp/mihomo_*.deb curl \
    && rm -rf /var/lib/apt/lists/* /tmp/mihomo_*.deb \
    && install -d -o mihomo -g mihomo -m 0750 /run/mihomo
USER mihomo
WORKDIR /var/lib/mihomo
ENTRYPOINT ["/usr/bin/mihomo", "-d", "/var/lib/mihomo"]
CMD ["-f", "/etc/mihomo/config.yaml"]
