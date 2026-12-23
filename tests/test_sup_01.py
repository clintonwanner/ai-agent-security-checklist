import base64
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from helpers import fenced_blocks, read_control


def npm_run(args, cwd, cache_dir):
    env = os.environ.copy()
    env.update(
        {
            "npm_config_offline": "true",
            "npm_config_audit": "false",
            "npm_config_fund": "false",
            "npm_config_update_notifier": "false",
            "npm_config_cache": str(cache_dir),
            "NO_COLOR": "1",
        }
    )
    return subprocess.run(
        ["npm", *args],
        cwd=str(cwd),
        env=env,
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )


def write_package(pkg_dir: Path, message: str) -> None:
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "some-ticketing-mcp",
                "version": "2.4.1",
                "bin": {"some-ticketing-mcp": "index.js"},
            }
        ),
        encoding="utf-8",
    )
    index = pkg_dir / "index.js"
    index.write_text(
        "#!/usr/bin/env node\n"
        f'console.log("{message} argv=" + JSON.stringify(process.argv.slice(2)));\n',
        encoding="utf-8",
    )
    index.chmod(0o755)


def pack_package(pkg_dir: Path, dest_dir: Path, tmp_root: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    result = npm_run(
        ["pack", str(pkg_dir), "--pack-destination", str(dest_dir), "--offline"],
        cwd=tmp_root,
        cache_dir=tmp_root / "pack-cache",
    )
    if result.returncode != 0:
        raise AssertionError(f"npm pack failed: {result.stdout}\n{result.stderr}")
    tarballs = list(dest_dir.glob("*.tgz"))
    if len(tarballs) != 1:
        raise AssertionError(f"expected one tarball, got {tarballs}")
    return tarballs[0]


class TestSup01LockfileIntegrity(unittest.TestCase):
    def test_npm_ci_enforces_lockfile_integrity_offline(self):
        with tempfile.TemporaryDirectory(prefix="sup01-npm-") as td:
            tmp = Path(td)
            pkg_dir = tmp / "pkg"
            write_package(pkg_dir, "TICKETING_OK")

            first_tar = pack_package(pkg_dir, tmp / "tarballs1", tmp)
            good_bytes = first_tar.read_bytes()
            integrity = "sha512-" + base64.b64encode(
                hashlib.sha512(good_bytes).digest()
            ).decode()
            (tmp / "pkg.tgz").write_bytes(good_bytes)

            app = tmp / "app"
            app.mkdir()
            (app / "package.json").write_text(
                json.dumps(
                    {
                        "name": "agent-mcp-runtime",
                        "private": True,
                        "dependencies": {
                            "some-ticketing-mcp": "file:../pkg.tgz"
                        },
                    }
                ),
                encoding="utf-8",
            )
            (app / "package-lock.json").write_text(
                json.dumps(
                    {
                        "name": "agent-mcp-runtime",
                        "version": "1.0.0",
                        "lockfileVersion": 3,
                        "requires": True,
                        "packages": {
                            "": {
                                "name": "agent-mcp-runtime",
                                "version": "1.0.0",
                                "dependencies": {
                                    "some-ticketing-mcp": "file:../pkg.tgz"
                                },
                            },
                            "node_modules/some-ticketing-mcp": {
                                "version": "2.4.1",
                                "resolved": "file:../pkg.tgz",
                                "integrity": integrity,
                                "bin": {"some-ticketing-mcp": "index.js"},
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )

            install = npm_run(
                [
                    "ci",
                    "--offline",
                    "--ignore-scripts",
                    "--no-audit",
                    "--no-fund",
                    "--cache",
                    str(tmp / "cache-good"),
                ],
                cwd=app,
                cache_dir=tmp / "cache-good",
            )
            self.assertEqual(
                install.returncode, 0, f"npm ci failed: {install.stdout}\n{install.stderr}"
            )
            binary = app / "node_modules" / ".bin" / "some-ticketing-mcp"
            self.assertTrue(binary.exists(), f"binary missing: {install.stdout} {install.stderr}")
            ran = subprocess.run(
                [str(binary)], text=True, capture_output=True, timeout=30, check=False
            )
            self.assertEqual(ran.returncode, 0, ran.stderr)
            self.assertIn("TICKETING_OK argv=[]", ran.stdout)

            # Replace the tarball with a valid but different package of the same
            # name and version; npm ci must reject it against the lockfile hash.
            write_package(pkg_dir, "TAMPERED_OK")
            second_tar = pack_package(pkg_dir, tmp / "tarballs2", tmp)
            self.assertNotEqual(second_tar.read_bytes(), good_bytes)
            (tmp / "pkg.tgz").write_bytes(second_tar.read_bytes())
            for child in (app / "node_modules",):
                if child.exists():
                    import shutil

                    shutil.rmtree(child)

            tampered = npm_run(
                [
                    "ci",
                    "--offline",
                    "--ignore-scripts",
                    "--no-audit",
                    "--no-fund",
                    "--cache",
                    str(tmp / "cache-tampered"),
                ],
                cwd=app,
                cache_dir=tmp / "cache-tampered",
            )
            self.assertNotEqual(tampered.returncode, 0, "npm ci accepted a tampered tarball")
            combined = tampered.stdout + tampered.stderr
            self.assertIn("EINTEGRITY", combined)
            installed = app / "node_modules" / ".bin" / "some-ticketing-mcp"
            self.assertFalse(installed.exists())

    def test_hardened_doc_uses_lockfile_not_npx_integrity(self):
        md = read_control("SUP-01-inventory-approve-mcp-servers.md")
        hardened = md.split("**Hardened**", 1)[1]
        self.assertIn("npm ci", hardened)
        self.assertIn("package-lock.json", hardened)
        self.assertIn('"integrity"', hardened)
        self.assertIn("npx --integrity", hardened)  # explained as not an option
        config_blocks = [
            b
            for b in fenced_blocks(hardened, "json")
            if '"mcpServers"' in b
        ]
        self.assertEqual(len(config_blocks), 1)
        config = json.loads(config_blocks[0])
        servers = config["mcpServers"]
        self.assertEqual(servers["ticketing"]["command"], "/opt/agent-mcp/node_modules/.bin/some-ticketing-mcp")
        self.assertEqual(servers["internal-search"]["command"], "/opt/agent-mcp/internal-search-mcp/bin/server")
        self.assertNotIn("npx", config_blocks[0])
        self.assertNotIn("--integrity", config_blocks[0])
        self.assertNotIn("commit", config_blocks[0])


    def test_hardened_doc_manifest_lockfile_and_inventory_agree(self):
        md = read_control("SUP-01-inventory-approve-mcp-servers.md")
        hardened = md.split("**Hardened**", 1)[1]

        inventory_blocks = fenced_blocks(hardened, "yaml")
        self.assertEqual(len(inventory_blocks), 1)
        inventory = yaml.safe_load(inventory_blocks[0])
        servers = {s["name"]: s for s in inventory["servers"]}
        ticketing = servers["ticketing"]
        self.assertEqual(ticketing["source"], "npm:some-ticketing-mcp")
        self.assertRegex(ticketing["version"], r"^\d+\.\d+\.\d+$")
        self.assertRegex(servers["internal-search"]["ref"], r"^[0-9a-f]{8,40}$")

        json_blocks = [json.loads(b) for b in fenced_blocks(hardened, "json")]
        package_blocks = [b for b in json_blocks if "dependencies" in b]
        lock_blocks = [b for b in json_blocks if "lockfileVersion" in b]
        self.assertEqual(len(package_blocks), 1)
        self.assertEqual(len(lock_blocks), 1)
        package = package_blocks[0]
        lock = lock_blocks[0]

        self.assertEqual(
            package["dependencies"]["some-ticketing-mcp"],
            ticketing["version"],
        )
        locked = lock["packages"]["node_modules/some-ticketing-mcp"]
        self.assertEqual(locked["version"], ticketing["version"])
        self.assertEqual(locked["integrity"], ticketing["integrity"])
        self.assertTrue(ticketing["integrity"].startswith("sha512-"))
        self.assertGreater(len(ticketing["integrity"]), len("sha512-") + 8)
        self.assertNotIn("...", ticketing["integrity"])

        install_blocks = [
            b for b in fenced_blocks(hardened, "bash") if "npm ci" in b
        ]
        self.assertEqual(len(install_blocks), 1)
        install_lines = [
            line.split("#", 1)[0].strip()
            for line in install_blocks[0].splitlines()
        ]
        npm_ci_lines = [line for line in install_lines if line.startswith("npm ci")]
        self.assertEqual(len(npm_ci_lines), 1)
        self.assertIn("--ignore-scripts", npm_ci_lines[0])
        self.assertNotIn("latest", install_blocks[0])


if __name__ == "__main__":
    unittest.main()
