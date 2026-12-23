#!/usr/bin/env bash
# Scan and inventory the exact archived Docker image on a trusted CI runner.
set -euo pipefail

output=$1
archive=$2
image=$3
cache=$(docker volume create)
trap 'docker volume rm "$cache" >/dev/null' EXIT
scanner=aquasec/trivy@sha256:086971aaf400beebd94e8300fd8ea623774419597169156cec56eec5b00dfb1e
scan() {
    docker run --rm --mount "type=bind,source=$output,target=/input,readonly" \
        --mount "type=volume,source=$cache,target=/root/.cache/trivy" "$scanner" \
        image --db-repository ghcr.io/aquasecurity/trivy-db:2 --timeout 3m \
        --no-progress --input "/input/$archive" "$@"
}
image_id=$(docker image inspect --format '{{.Id}}' "$image")
printf 'image-id %s\n' "$image_id" > "$output/runtime.txt"
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --entrypoint sh "$image_id" -ec '
        cat /etc/os-release
        python --version
        python -c "import sys; assert sys.version_info[:2] == (3, 12)"
        ssh -V 2>&1
        for package in openssh-client libc6 libc-bin login passwd; do
            version=$(dpkg-query -W -f="\${Version}" "$package")
            printf "%s\t%s\n" "$package" "$version"
        done
    ' >> "$output/runtime.txt"
scan --scanners vuln --list-all-pkgs --format json > "$output/trivy.json"
scan --skip-db-update --format cyclonedx > "$output/sbom.cdx.json"
cat "$output/runtime.txt"
jq -r '.Results[] | [.Target, ([.Vulnerabilities[]? | select(.Severity == "HIGH")] | length), ([.Vulnerabilities[]? | select(.Severity == "CRITICAL")] | length)] | @tsv' "$output/trivy.json"
