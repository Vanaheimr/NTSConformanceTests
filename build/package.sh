#!/usr/bin/env bash
#
# Packs the command line tools of a release: norn, nts-server-report, nts-load-test and
# evil-time-server, together with .NET, so that whoever wants to use them needs nothing else.
#
#   build/package.sh OUTPUT-DIRECTORY [RUNTIME...]
#
# The release workflow runs this, and so can anybody: what it packs is what the gitlinks pin.

set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$1"
shift

runtimes=("$@")
[ ${#runtimes[@]} -gt 0 ] || runtimes=(win-x64 linux-x64 linux-arm64)

# Before anything is written, as that may be written into the repository.
changes="$(git -C "$root" status --porcelain)"

mkdir -p "$out"
out="$(cd "$out" && pwd)"

version="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$root/build/CommonTestSettings.props")"
[ -n "$version" ] || { echo "build/CommonTestSettings.props names no version" >&2; exit 1; }

projects=(
  libs/Norn/NornCLI/NornCLI.csproj
  src/NTSServerReport/NTSServerReport.csproj
  src/NTSLoadTest/NTSLoadTest.csproj
  src/EvilTimeServer/EvilTimeServer.csproj
)

packages="$(dotnet nuget locals global-packages --list | sed 's/^global-packages: *//' | tr -d '\r')"
packages="${packages//\\//}"

# licenses DIRECTORY RUNTIME: the licence of everything that is in there, as all of them ask for.
# A package that does not say what its licence is stops this: then somebody has to find out.
licenses() {

  local to="$1/licenses" runtime="$2" file library package id version from expression

  mkdir -p "$to"
  cp "$root/LICENSE" "$to/NTSConformanceTests-LICENSE.txt"

  for library in "$root"/libs/*/; do
    for file in LICENSE NOTICE; do
      [ ! -f "$library$file" ] || cp "$library$file" "$to/$(basename "$library")-$file.txt"
    done
  done

  # .NET itself.
  version="$(sed -n '/"Microsoft.NETCore.App"/{n;s/.*"version": "\([^"]*\)".*/\1/p;}' "$1/norn.runtimeconfig.json")"
  from="$packages/microsoft.netcore.app.runtime.$runtime/$version"
  cp "$from/LICENSE.TXT"              "$to/dotnet-LICENSE.txt"
  cp "$from/THIRD-PARTY-NOTICES.TXT"  "$to/dotnet-THIRD-PARTY-NOTICES.txt"

  {
    echo "The packages in this archive, from https://www.nuget.org/packages/, and their licences."
    echo "Where a package brings the text of its licence, it is beside this file."
    echo
    while read -r package; do

      id="${package%/*}"
      version="${package#*/}"
      from="$packages/$(tr '[:upper:]' '[:lower:]' <<< "$package")"
      expression="$(sed -n 's:.*<license type="expression">\([^<]*\)</license>.*:\1:p' "$from"/*.nuspec)"
      file="$(find "$from" -maxdepth 1 -iname 'license*' | head -n 1)"

      [ -n "$expression$file" ] || { echo "$package does not say what its licence is" >&2; exit 1; }

      [ -z "$file" ] || cp "$file" "$to/$id-LICENSE.txt"
      echo "$id $version: ${expression:-see $id-LICENSE.txt}, $(sed -n 's:.*<copyright>\([^<]*\)</copyright>.*:\1:p' "$from"/*.nuspec)"

    done < <(cat "$1"/*.deps.json | tr -d '\r' | sed -n '/": {$/{h;n;/"type": "package"/{x;s/^ *"\([^"]*\)": {$/\1/p;}}' | sort -u)
  } > "$to/PACKAGES.txt"

}

for runtime in "${runtimes[@]}"; do

  name="nts-tools-$version-$runtime"
  directory="$out/$name"

  # One directory for all of them, as they are made of the same libraries.
  for project in "${projects[@]}"; do
    dotnet publish "$root/$project" --configuration Release --runtime "$runtime" --self-contained true \
           --output "$directory" -p:DebugType=none -nodeReuse:false --verbosity quiet
  done

  licenses "$directory" "$runtime"

  {
    echo "nts-tools $version for $runtime"
    echo
    echo "Built from these commits, of https://github.com/Vanaheimr/ each:"
    echo "  $(git -C "$root" rev-parse HEAD) NTSConformanceTests"
    git -C "$root" submodule status | sed 's:^.\([0-9a-f]*\) libs/\([^ ]*\).*:  \1 \2:'
    if [ -n "$changes" ]; then
      echo
      echo "and from changes that are in none of them: this is not a release."
    fi
  } > "$directory/BUILD.txt"

  case "$runtime" in
    win-*)  rm -f "$out/$name.zip"
            if command -v zip > /dev/null
            then (cd "$out" && zip -qr "$name.zip" "$name")
            else (cd "$out" && powershell -NoProfile -Command "Compress-Archive -Path '$name' -DestinationPath '$name.zip'")
            fi ;;
    *)      # What is to be started is packed by itself and told so: packed on Windows, where no
            # file has that permission, nothing could be started otherwise.
            started=()
            nobody=(--owner=root:0 --group=root:0)     # and not whoever packed it
            for program in norn nts-server-report nts-load-test evil-time-server createdump; do
              [ ! -f "$directory/$program" ] || started+=("$name/$program")
            done
            rm -f "$out/$name.tar" "$out/$name.tar.gz"
            tar -C "$out" "${nobody[@]}" --mode=u=rwX,go=rX -cf "$out/$name.tar" "${started[@]/#/--exclude=}" "$name"
            tar -C "$out" "${nobody[@]}" --mode=755         -rf "$out/$name.tar" "${started[@]}"
            gzip "$out/$name.tar" ;;
  esac

  rm -r "$directory"

done

(
  cd "$out"
  shopt -s nullglob
  sha256sum nts-tools-"$version"-*.zip nts-tools-"$version"-*.tar.gz > SHA256SUMS
)

cat "$out/SHA256SUMS"
