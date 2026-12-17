import pytest

from scori.manifest_edit import is_writable, line_updater_for


def test_python_requirements_txt() -> None:
    updater = line_updater_for("requirements.txt")
    assert updater is not None
    assert updater("requests>=2.28.0\n", "requests", "2.32.3") == "requests==2.32.3\n"


def test_python_pinned() -> None:
    updater = line_updater_for("pyproject.toml")
    assert updater is not None
    assert updater("django==3.2.0\n", "django", "5.1.0") == "django==5.1.0\n"


def test_python_no_match() -> None:
    updater = line_updater_for("requirements.txt")
    assert updater is not None
    assert updater("# comment\n", "requests", "2.32.3") is None
    assert updater("flask>=2.0\n", "requests", "2.32.3") is None


def test_python_hyphenated_package() -> None:
    updater = line_updater_for("requirements.txt")
    assert updater is not None
    assert (
        updater("python-dotenv>=1.0.0\n", "python-dotenv", "1.1.0")
        == "python-dotenv==1.1.0\n"
    )
    assert (
        updater("python_dotenv>=1.0.0\n", "python-dotenv", "1.1.0")
        == "python_dotenv==1.1.0\n"
    )


def test_python_dotted_package() -> None:
    updater = line_updater_for("setup.cfg")
    assert updater is not None
    assert (
        updater("zope.interface>=5.0.0\n", "zope.interface", "6.0.0")
        == "zope.interface==6.0.0\n"
    )


def test_npm_package_json() -> None:
    updater = line_updater_for("package.json")
    assert updater is not None
    assert (
        updater('    "lodash": "^4.17.20",\n', "lodash", "4.17.21")
        == '    "lodash": "4.17.21",\n'
    )
    assert updater('    "left-pad": "1.0.0"\n', "left-pad", "1.0.1") == (
        '    "left-pad": "1.0.1"\n'
    )
    assert updater('    "react": "^18.0.0"\n', "react-dom", "18.3.1") is None


def test_npm_scoped_package() -> None:
    updater = line_updater_for("package.json")
    assert updater is not None
    assert (
        updater('    "@babel/core": "~7.20.0",\n', "@babel/core", "7.24.0")
        == '    "@babel/core": "7.24.0",\n'
    )


def test_composer_json_same_as_npm() -> None:
    updater = line_updater_for("composer.json")
    assert updater is not None
    assert (
        updater('    "symfony/console": "^6.0",\n', "symfony/console", "7.1.0")
        == '    "symfony/console": "7.1.0",\n'
    )


def test_go_mod_single_require() -> None:
    updater = line_updater_for("go.mod")
    assert updater is not None
    assert (
        updater("require github.com/foo/bar v1.2.3\n", "github.com/foo/bar", "1.3.0")
        == "require github.com/foo/bar v1.3.0\n"
    )


def test_go_mod_block_require() -> None:
    updater = line_updater_for("go.mod")
    assert updater is not None
    assert (
        updater("\tgithub.com/foo/bar v1.2.3\n", "github.com/foo/bar", "1.3.0")
        == "\tgithub.com/foo/bar v1.3.0\n"
    )


def test_cargo_toml_simple() -> None:
    updater = line_updater_for("Cargo.toml")
    assert updater is not None
    assert updater('serde = "1.0.100"\n', "serde", "1.0.210") == 'serde = "1.0.210"\n'


def test_cargo_toml_table_form() -> None:
    updater = line_updater_for("Cargo.toml")
    assert updater is not None
    line = 'tokio = { version = "1.20.0", features = ["full"] }\n'
    result = updater(line, "tokio", "1.40.0")
    assert result == 'tokio = { version = "1.40.0", features = ["full"] }\n'


def test_dotnet_csproj_package_reference() -> None:
    updater = line_updater_for("MyApp.csproj")
    assert updater is not None
    line = '    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />\n'
    result = updater(line, "Newtonsoft.Json", "13.0.3")
    assert result == (
        '    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />\n'
    )


def test_dotnet_packages_config() -> None:
    updater = line_updater_for("packages.config")
    assert updater is not None
    line = '  <package id="NUnit" version="3.12.0" targetFramework="net472" />\n'
    result = updater(line, "NUnit", "3.14.0")
    assert result == (
        '  <package id="NUnit" version="3.14.0" targetFramework="net472" />\n'
    )


def test_ruby_gemfile() -> None:
    updater = line_updater_for("Gemfile")
    assert updater is not None
    assert (
        updater('gem "rails", "~> 7.0.0"\n', "rails", "7.1.3")
        == 'gem "rails", "7.1.3"\n'
    )
    assert updater("gem 'rack'\n", "rack", "3.0.0") is None


def test_dart_pubspec_yaml() -> None:
    updater = line_updater_for("pubspec.yaml")
    assert updater is not None
    assert updater("  http: ^1.1.0\n", "http", "1.2.0") == "  http: 1.2.0\n"


@pytest.mark.parametrize(
    "source_file",
    [
        "requirements.txt",
        "pyproject.toml",
        "setup.cfg",
        "package.json",
        "composer.json",
        "go.mod",
        "Cargo.toml",
        "packages.config",
        "Gemfile",
        "pubspec.yaml",
        "src/MyApp.csproj",
    ],
)
def test_is_writable_true(source_file: str) -> None:
    assert is_writable(source_file) is True


@pytest.mark.parametrize(
    "source_file",
    [
        "pom.xml",
        "build.gradle",
        "Package.swift",
        "mix.exs",
        "foo.rockspec",
        ".github/workflows/ci.yml",
    ],
)
def test_is_writable_false(source_file: str) -> None:
    assert is_writable(source_file) is False
    assert line_updater_for(source_file) is None
