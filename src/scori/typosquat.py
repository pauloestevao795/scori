"""Typosquat detection — flags a dependency whose name is suspiciously close
to a much more popular package in the same ecosystem.

Answers a different question than the friction score, same principle as
`scorecard_score` (v2.7.0), `license` (v2.8.0), and `install_script_risk`
(v2.11.0): not "is this version jump risky" but "does this *name* look like
it's impersonating a popular package" — a real, well-documented
supply-chain attack vector (e.g. the real npm `crossenv` package, which
impersonated `cross-env` by dropping its hyphen; `colourama` impersonating
`colorama` on PyPI; `python3-dateutil` impersonating `python-dateutil`).
Never folded into the 0-100 friction score.

scori has a hard "no account required" guarantee and avoids any paid or
rate-limited third-party API, so this can't be a live lookup against a
ranking service. Instead, `_POPULAR_NPM`/`_POPULAR_PYPI` below are small,
*static* seed lists of a few hundred well-known, long-established package
names per ecosystem — a deliberately hand-curated snapshot, not a live or
exhaustive "top N" ranking, and it will drift stale over time the same way
any bundled reference data does. Scoped to just these two ecosystems —
npm and PyPI are where the overwhelming majority of real-world
typosquatting incidents have actually happened — rather than producing 11
more shallow, unmaintained lists for ecosystems with far fewer documented
cases. Every other ecosystem reports `typosquat_risk: None`, same honesty
principle as `install_script_risk`'s own partial coverage: `None` means
"no reference list to check against," never "confirmed safe."
"""

from __future__ import annotations

_POPULAR_NPM: frozenset[str] = frozenset({
    "lodash", "chalk", "react", "react-dom", "express", "axios", "commander",
    "debug", "webpack", "eslint", "typescript", "vue", "moment", "jquery",
    "underscore", "async", "request", "color", "yargs", "inquirer", "glob",
    "rimraf", "mkdirp", "fs-extra", "minimist", "semver", "uuid", "ms",
    "tslib", "core-js", "classnames", "prop-types", "redux", "react-redux",
    "next", "nuxt", "koa", "socket.io", "mongoose", "sequelize", "jest",
    "mocha", "chai", "sinon", "karma", "jasmine", "webpack-cli",
    "babel-loader", "css-loader", "style-loader", "sass-loader", "less",
    "sass", "postcss", "autoprefixer", "eslint-plugin-react", "prettier",
    "husky", "lint-staged", "nodemon", "pm2", "dotenv", "cors",
    "body-parser", "helmet", "morgan", "winston", "bunyan", "pino", "joi",
    "yup", "zod", "ajv", "validator", "moment-timezone", "date-fns",
    "dayjs", "luxon", "rxjs", "immutable", "ramda", "bluebird", "q", "co",
    "through2", "readable-stream", "stream-browserify", "buffer",
    "crypto-js", "bcrypt", "bcryptjs", "jsonwebtoken", "passport",
    "passport-jwt", "passport-local", "multer", "sharp", "jimp", "canvas",
    "puppeteer", "playwright", "cheerio", "jsdom", "node-fetch",
    "isomorphic-fetch", "got", "superagent", "ky", "cross-fetch", "ws",
    "socket.io-client", "graphql", "apollo-server", "apollo-client",
    "typeorm", "prisma", "knex", "pg", "mysql", "mysql2", "sqlite3",
    "redis", "ioredis", "aws-sdk", "firebase", "stripe", "twilio",
    "nodemailer", "nanoid", "shortid", "faker", "uglify-js", "terser",
    "rollup", "vite", "esbuild", "parcel", "gulp", "grunt", "browserify",
    "webpack-dev-server", "http-server", "serve", "concurrently",
    "cross-env", "del", "globby", "fast-glob", "chokidar", "vinyl",
    "gulp-sass", "gulp-uglify", "tailwindcss", "bootstrap",
    "@mui/material", "antd", "styled-components", "clsx", "framer-motion",
    "three", "d3", "chart.js", "qs", "query-string", "url-parse",
    "path-to-regexp", "cookie", "cookie-parser", "express-session",
    "express-validator", "formidable", "busboy", "archiver", "adm-zip",
    "tar", "yauzl", "mime", "mime-types", "content-type", "accepts",
    "negotiator", "vary", "etag", "fresh", "send", "serve-static",
    "finalhandler", "on-finished", "destroy", "encodeurl", "statuses",
    "http-errors", "raw-body", "type-is", "bytes", "colors", "cli-color",
    "ora", "boxen", "figlet", "cli-table3", "cli-progress", "prompts",
    "enquirer", "yargs-parser", "meow", "left-pad", "is-odd", "is-array",
    "is-string", "is-number", "deep-equal", "fast-deep-equal", "deepmerge",
    "object-assign", "flatten", "eslint-config-airbnb",
    "eslint-config-prettier", "babel-core", "@babel/core",
    "@babel/preset-env", "webpack-merge", "vue-router", "vuex", "pinia",
    "axios-retry", "node-cron", "cron", "lru-cache", "p-limit", "p-queue",
    "execa", "cross-spawn", "which", "shelljs", "chokidar-cli",
})

_POPULAR_PYPI: frozenset[str] = frozenset({
    "requests", "urllib3", "certifi", "charset-normalizer", "idna",
    "numpy", "pandas", "scipy", "matplotlib", "scikit-learn", "flask",
    "django", "fastapi", "starlette", "uvicorn", "gunicorn", "celery",
    "redis", "pymongo", "sqlalchemy", "psycopg2", "pymysql", "boto3",
    "botocore", "click", "pyyaml", "jinja2", "markupsafe", "werkzeug",
    "itsdangerous", "cryptography", "pyopenssl", "pyjwt", "bcrypt",
    "passlib", "six", "python-dateutil", "pytz", "tzdata", "attrs",
    "packaging", "setuptools", "wheel", "pip", "virtualenv", "pipenv",
    "poetry", "tox", "pytest", "pytest-cov", "coverage", "mock", "nose",
    "tqdm", "rich", "colorama", "termcolor", "tabulate", "pyparsing",
    "regex", "lxml", "beautifulsoup4", "html5lib", "soupsieve", "pillow",
    "opencv-python", "scikit-image", "imageio", "seaborn", "plotly",
    "bokeh", "sympy", "networkx", "nltk", "spacy", "gensim",
    "transformers", "torch", "tensorflow", "keras", "xgboost", "lightgbm",
    "catboost", "joblib", "dask", "pyarrow", "h5py", "statsmodels",
    "patsy", "cython", "numba", "llvmlite", "protobuf", "grpcio",
    "requests-oauthlib", "oauthlib", "google-auth",
    "google-api-python-client", "google-cloud-storage",
    "azure-storage-blob", "paramiko", "fabric", "ansible", "docker",
    "kubernetes", "pyserial", "pyusb", "pyaudio", "sounddevice", "pygame",
    "kivy", "wxpython", "pyqt5", "pyside2", "flask-sqlalchemy",
    "flask-login", "flask-wtf", "flask-migrate", "djangorestframework",
    "kombu", "billiard", "amqp", "pika", "pyzmq", "aiohttp", "aiofiles",
    "anyio", "trio", "httpx", "httpcore", "h11", "h2", "hyperframe",
    "hpack", "websockets", "python-socketio", "python-engineio",
    "marshmallow", "pydantic", "cerberus", "voluptuous", "jsonschema",
    "toml", "tomli", "python-dotenv", "environs", "dynaconf", "loguru",
    "structlog", "sentry-sdk", "newrelic", "prometheus-client", "statsd",
    "pyinstaller", "cx-freeze", "nuitka", "black", "isort", "flake8",
    "pylint", "mypy", "bandit", "safety", "pip-audit", "pre-commit",
    "cookiecutter", "faker", "factory-boy", "hypothesis", "freezegun",
    "responses", "httpretty", "vcrpy", "moto", "localstack", "s3transfer",
    "awscli", "pycryptodome", "pynacl", "argon2-cffi", "typing-extensions",
    "exceptiongroup", "iniconfig", "pluggy", "platformdirs", "filelock",
    "distlib", "zipp", "importlib-metadata", "wcwidth", "pygments",
    "markdown", "docutils", "sphinx", "mkdocs", "jupyter", "ipython",
    "notebook", "jupyterlab", "ipykernel", "traitlets",
})

_POPULAR_BY_ECOSYSTEM: dict[str, frozenset[str]] = {
    "npm": _POPULAR_NPM,
    "python": _POPULAR_PYPI,
}


def _normalize(name: str) -> str:
    """Lowercase, and fold underscores into hyphens — PyPI itself treats
    "_"/"-"/"." as equivalent in a package name (PEP 503), and npm scoped
    packages aside, the same convention is common enough in practice that
    treating e.g. "python_dateutil" and "python-dateutil" as identical
    avoids a false positive on a package flagging against its own name
    under a different separator. Does NOT remove or insert separators —
    "crossenv" (a real malicious npm package) still differs from
    "cross-env" by one character, which is exactly the point."""
    return name.strip().lower().replace("_", "-")


def _levenshtein(a: str, b: str) -> int:
    """Classic edit distance (insertions/deletions/substitutions), O(n*m).
    Package names are short (almost always under ~30 characters) and each
    is compared against at most a few hundred popular names, so no
    stdlib fuzzy-matching library is needed for this to be fast enough."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr[j] = min(
                prev[j] + 1,  # deletion
                curr[j - 1] + 1,  # insertion
                prev[j - 1] + cost,  # substitution
            )
        prev = curr
    return prev[-1]


def check_typosquat(name: str, ecosystem: str) -> tuple[bool | None, str | None]:
    """Whether `name` looks like a typosquat of a popular package in
    `ecosystem`. Returns (None, None) when `ecosystem` has no reference
    list at all (every ecosystem but "npm"/"python") — not a claim the
    name is safe. Otherwise (False, None) when clear (including when the
    name genuinely *is* the popular package), or (True, similar_to) with
    the specific popular name it's suspiciously close to.

    Threshold is deliberately tight: edit distance <= 1 for short names
    (<= 6 characters, where a 2-character edit is proportionally enormous
    and would flag unrelated short words constantly) and <= 2 for longer
    ones — chosen to catch real historical pairs (e.g. "reqeusts" vs.
    "requests", distance 2; "crossenv" vs. "cross-env", distance 1)
    without flagging merely-similar-length unrelated names.
    """
    popular = _POPULAR_BY_ECOSYSTEM.get(ecosystem)
    if popular is None:
        return None, None

    normalized = _normalize(name)
    if normalized in popular:
        return False, None

    threshold = 1 if len(normalized) <= 6 else 2
    best_match: str | None = None
    best_distance = threshold + 1
    for candidate in popular:
        if abs(len(candidate) - len(normalized)) > threshold:
            continue  # length diff alone already exceeds the threshold
        distance = _levenshtein(normalized, candidate)
        if distance <= threshold and distance < best_distance:
            best_distance = distance
            best_match = candidate

    if best_match is not None:
        return True, best_match
    return False, None
