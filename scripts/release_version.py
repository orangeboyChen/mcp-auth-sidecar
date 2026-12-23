import argparse
from dataclasses import dataclass
import re
import sys


NUMBER = r"(0|[1-9][0-9]*)"
IDENTIFIER = r"(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-({IDENTIFIER}(?:\.{IDENTIFIER})*))?")
TAG_PREFIX = "refs/tags/"
BUMP_COMPONENTS = ("major", "minor", "patch")
MAX_IMAGE_TAG_LENGTH = 128


@dataclass(frozen=True)
class ReleaseVersion:
    tag: str
    image_tag: str
    prerelease: bool


def parse_version(value):
    if len(value) > MAX_IMAGE_TAG_LENGTH:
        return None
    return SEMVER.fullmatch(value)


def remote_tags(lines):
    """Read the tag names from git ls-remote --refs --tags."""
    tags = set()
    for line in lines:
        _, _, ref = line.rstrip("\n").partition("\t")
        if ref.startswith(TAG_PREFIX):
            tags.add(ref.removeprefix(TAG_PREFIX))
    return tags


def resolve_version(explicit, bump, existing):
    explicit = explicit.strip()
    if explicit:
        image_tag = explicit.removeprefix("v")
    else:
        if bump not in BUMP_COMPONENTS:
            raise ValueError("Choose a major, minor or patch bump.")
        stable_versions = []
        for tag in existing:
            if tag.startswith("v"):
                match = parse_version(tag[1:])
                if match and match[4] is None:
                    stable_versions.append(tuple(int(match[i]) for i in (1, 2, 3)))
        base = list(max(stable_versions, default=(0, 0, 0)))
        index = BUMP_COMPONENTS.index(bump)
        base[index] += 1
        base[index + 1 :] = [0] * (2 - index)
        image_tag = ".".join(str(value) for value in base)

    match = parse_version(image_tag)
    if not match:
        raise ValueError("Use a version such as v1.2.3 or v1.2.3-rc.1.")
    tag = "v" + image_tag
    if tag in existing:
        raise ValueError(f"Git tag {tag} already exists.")
    return ReleaseVersion(tag, image_tag, match[4] is not None)


def main():
    parser = argparse.ArgumentParser(description="Resolve GitHub and GHCR release tags.")
    parser.add_argument("--version", default="")
    parser.add_argument("--bump", default="patch")
    args = parser.parse_args()
    try:
        release = resolve_version(args.version, args.bump, remote_tags(sys.stdin))
    except ValueError as error:
        parser.exit(1, f"{error}\n")
    print(f"tag={release.tag}")
    print(f"image_tag={release.image_tag}")
    print(f"prerelease={str(release.prerelease).lower()}")


if __name__ == "__main__":
    main()
