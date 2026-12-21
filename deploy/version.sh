#!/bin/sh
# The version the images are built with: the nearest tag, the commits since it and the commit, and "-dirty" when the
# tree has changes; a tag alone for a tagged commit. Run it in the checkout, not in Docker, so that .git is never in
# the build context, and pass the output as the build argument VERSION:
#   docker build --build-arg VERSION="$(deploy/version.sh)" -f deploy/chitond/Dockerfile .
exec git describe --tags --always --dirty
