"""scori — Software Composition Risk Intelligence.

Score the real cost of updating a dependency.

Stable public API (guaranteed not to change in 1.x releases):
    Dependency        — TypedDict describing a declared dependency
    FrictionResult    — TypedDict with the full scored result
    FrictionLabel     — Literal["Low", "Medium", "High", "Critical"]
    VersionJump       — Literal["patch", "minor", "major", "unknown"]
    compute()         — score a single Python dependency → FrictionResult
    compute_npm()     — score a single npm dependency → FrictionResult
    compute_go()      — score a single Go module dependency → FrictionResult
    compute_rust()    — score a single Rust (crates.io) dependency → FrictionResult
    compute_java()    — score a single Java (Maven) dependency → FrictionResult
    compute_dotnet()  — score a single C#/.NET (NuGet) dependency → FrictionResult
    compute_ruby()    — score a single Ruby (RubyGems) dependency → FrictionResult
    compute_php()     — score a single PHP (Packagist) dependency → FrictionResult
    compute_dart()    — score a single Dart (pub.dev) dependency → FrictionResult
    compute_swift()   — score a single Swift (SwiftPM) dependency → FrictionResult
    compute_elixir()  — score a single Elixir (Hex.pm) dependency → FrictionResult
    compute_lua()     — score a single Lua (LuaRocks) dependency → FrictionResult
    compute_ghactions() — score a single GitHub Actions dependency → FrictionResult
    compute_docker()  — score a single Docker base-image pin → FrictionResult
    scan()            — discover Python dependencies in a project tree
    scan_npm()        — discover npm dependencies in a project tree
    scan_go()         — discover Go dependencies in a project tree
    scan_rust()       — discover Rust dependencies in a project tree
    scan_java()       — discover Java (Maven/Gradle) dependencies in a project tree
    scan_dotnet()     — discover C#/.NET (NuGet) dependencies in a project tree
    scan_ruby()       — discover Ruby (RubyGems) dependencies in a project tree
    scan_php()        — discover PHP (Packagist) dependencies in a project tree
    scan_dart()       — discover Dart (pub.dev) dependencies in a project tree
    scan_swift()      — discover Swift (SwiftPM) dependencies in a project tree
    scan_elixir()     — discover Elixir (Hex.pm) dependencies in a project tree
    scan_lua()        — discover Lua (LuaRocks) dependencies in a project tree
    scan_ghactions()  — discover GitHub Actions dependencies in a project tree
    scan_docker()     — discover Docker base-image pins in a project tree
    scan_all()        — discover all supported ecosystems in a project tree
"""

from ._types import Dependency, FrictionLabel, FrictionResult, VersionJump
from .dart import compute_dart, scan_dart
from .docker import compute_docker, scan_docker
from .dotnet import compute_dotnet, scan_dotnet
from .elixir import compute_elixir, scan_elixir
from .friction import compute
from .ghactions import compute_ghactions, scan_ghactions
from .golang import compute_go, scan_go
from .java import compute_java, scan_java
from .lua import compute_lua, scan_lua
from .npm import compute_npm, scan_npm
from .php import compute_php, scan_php
from .ruby import compute_ruby, scan_ruby
from .rust import compute_rust, scan_rust
from .scanner import scan, scan_all
from .swift import compute_swift, scan_swift

__version__ = "2.17.0"
__all__ = [
    "__version__",
    "compute",
    "compute_npm",
    "compute_go",
    "compute_rust",
    "compute_java",
    "compute_dotnet",
    "compute_ruby",
    "compute_php",
    "compute_dart",
    "compute_swift",
    "compute_elixir",
    "compute_lua",
    "compute_ghactions",
    "compute_docker",
    "scan",
    "scan_all",
    "scan_npm",
    "scan_go",
    "scan_rust",
    "scan_java",
    "scan_dotnet",
    "scan_ruby",
    "scan_php",
    "scan_dart",
    "scan_swift",
    "scan_elixir",
    "scan_lua",
    "scan_ghactions",
    "scan_docker",
    "Dependency",
    "FrictionLabel",
    "FrictionResult",
    "VersionJump",
]
