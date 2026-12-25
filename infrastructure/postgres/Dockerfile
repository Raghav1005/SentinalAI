FROM postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
# This service starts as postgres and never needs a root-to-postgres transition.
RUN set -eu; helper="$(command -v gosu)"; test -f "$helper"; rm -- "$helper"; ! command -v gosu
# Ship the merged filesystem without the base layer containing the removed binary.
FROM scratch
COPY --from=0 / /
ENV PG_MAJOR=16 PGDATA=/var/lib/postgresql/data LANG=en_US.utf8
STOPSIGNAL SIGINT
EXPOSE 5432
USER postgres
RUN test "$(id -u)" != 0 && test ! -e /usr/local/bin/gosu && command -v docker-entrypoint.sh && postgres --version && psql --version
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["postgres"]
