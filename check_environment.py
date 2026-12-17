"""Offline check for NetGuard's declared stable release ranges."""
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
import re


def problems(lookup=version) -> list[str]:
    failures = []
    for requirement in Path(__file__).with_name("requirements.txt").read_text().splitlines():
        if not requirement.strip() or requirement.startswith("#"):
            continue
        match = re.fullmatch(r"([\w.-]+)>=([\d.]+),<([\d.]+)", requirement)
        if not match:
            raise ValueError(f"Unsupported requirement format {requirement}")
        package, minimum, maximum = match.groups()
        try:
            installed = lookup(package)
        except PackageNotFoundError:
            installed = None
        if not installed or not re.fullmatch(r"\d+(?:\.\d+)*", installed):
            failures.append(requirement)
            continue
        current, lower, upper = [tuple(map(int, value.split("."))) + (0, 0)
                                 for value in (installed, minimum, maximum)]
        if not lower[:3] <= current[:3] < upper[:3]:
            failures.append(requirement)
    return failures


if __name__ == "__main__":
    invalid = problems()
    if invalid:
        raise SystemExit("Missing or incompatible dependencies - " + ", ".join(invalid))
