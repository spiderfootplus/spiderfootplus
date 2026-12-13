#!/bin/sh
# Entry point of the Docker images (Dockerfile, Dockerfile.legacy).
#
# Spiderfootplus keeps its scans, API keys and sign-in token in the data
# folder, /data. Who may write there depends on where the image runs: the
# image's own /data and a volume Docker makes for it belong to the
# unprivileged user "spider" (10001); a folder mounted from the host belongs
# to whoever owns it there; a volume a hosting platform attaches usually
# belongs to root.
#
# So the container starts as root and this script runs Spiderfootplus as the
# owner of the data folder: "spider" when nothing else is mounted, your own
# user for a folder of yours, root only for a folder that is root's. It never
# changes who owns a file. Started as another user (docker run --user, a
# Kubernetes runAsUser), there is nothing to decide and it runs as that user.
set -eu

if [ "$(id -u)" != 0 ]; then
    exec spiderfootplus "$@"
fi

dir="${SPIDERFOOTPLUS_DATA_DIR:-/data}"
uid="$(stat -c %u "$dir" 2>/dev/null || echo 0)"
gid="$(stat -c %g "$dir" 2>/dev/null || echo 0)"

if [ "$uid" != 0 ]; then
    # Without the right to change user (--cap-drop SETUID), stay root rather
    # than fail to start.
    if setpriv --reuid="$uid" --regid="$gid" --clear-groups true 2>/dev/null; then
        if [ "$uid" = 10001 ]; then
            export HOME=/home/spider
        fi
        exec setpriv --reuid="$uid" --regid="$gid" --clear-groups spiderfootplus "$@"
    fi
    echo "spiderfootplus: could not switch to user $uid, the owner of $dir; running as root" >&2
fi

exec spiderfootplus "$@"
