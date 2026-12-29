//! Curated popular-package dictionaries and typosquatting similarity checks.

use std::sync::OnceLock;

const NPM_POPULAR: &[&str] = &[
    "react",
    "react-dom",
    "react-router",
    "react-router-dom",
    "redux",
    "@reduxjs/toolkit",
    "lodash",
    "underscore",
    "axios",
    "express",
    "next",
    "vue",
    "vuex",
    "nuxt",
    "@angular/core",
    "@angular/common",
    "@angular/cli",
    "rxjs",
    "svelte",
    "solid-js",
    "preact",
    "gatsby",
    "@remix-run/react",
    "react-native",
    "electron",
    "typescript",
    "ts-node",
    "vite",
    "webpack",
    "webpack-cli",
    "rollup",
    "parcel",
    "esbuild",
    "@swc/core",
    "babel",
    "@babel/core",
    "@babel/preset-env",
    "eslint",
    "prettier",
    "stylelint",
    "jest",
    "vitest",
    "mocha",
    "chai",
    "sinon",
    "cypress",
    "playwright",
    "@playwright/test",
    "puppeteer",
    "@testing-library/react",
    "@testing-library/jest-dom",
    "enzyme",
    "supertest",
    "ava",
    "jasmine",
    "karma",
    "nyc",
    "nodemon",
    "pm2",
    "moment",
    "dayjs",
    "date-fns",
    "luxon",
    "uuid",
    "nanoid",
    "validator",
    "zod",
    "yup",
    "joi",
    "ajv",
    "ramda",
    "immutable",
    "immer",
    "clsx",
    "classnames",
    "debug",
    "chalk",
    "colors",
    "commander",
    "yargs",
    "minimist",
    "inquirer",
    "prompts",
    "ora",
    "boxen",
    "execa",
    "shelljs",
    "fs-extra",
    "glob",
    "globby",
    "rimraf",
    "mkdirp",
    "semver",
    "dotenv",
    "cross-env",
    "node-fetch",
    "cross-fetch",
    "isomorphic-fetch",
    "got",
    "undici",
    "node-html-parser",
    "koa",
    "fastify",
    "@hapi/hapi",
    "@nestjs/common",
    "@nestjs/core",
    "socket.io",
    "socket.io-client",
    "ws",
    "cors",
    "body-parser",
    "cookie",
    "cookie-parser",
    "compression",
    "morgan",
    "helmet",
    "jsonwebtoken",
    "bcrypt",
    "bcryptjs",
    "passport",
    "passport-local",
    "express-session",
    "multer",
    "formidable",
    "form-data",
    "sharp",
    "jimp",
    "mongoose",
    "sequelize",
    "typeorm",
    "prisma",
    "@prisma/client",
    "mysql",
    "mysql2",
    "pg",
    "redis",
    "ioredis",
    "sqlite3",
    "better-sqlite3",
    "knex",
    "mongodb",
    "amqplib",
    "graphql",
    "graphql-tag",
    "@apollo/server",
    "apollo-server",
    "jquery",
    "d3",
    "three",
    "chart.js",
    "echarts",
    "highcharts",
    "leaflet",
    "mapbox-gl",
    "gsap",
    "animejs",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "sass",
    "less",
    "styled-components",
    "@emotion/react",
    "@emotion/styled",
    "bootstrap",
    "bulma",
    "@mui/material",
    "antd",
    "@chakra-ui/react",
    "cheerio",
    "jsdom",
    "marked",
    "markdown-it",
    "sanitize-html",
    "dompurify",
    "highlight.js",
    "prismjs",
    "codemirror",
    "monaco-editor",
    "ace-builds",
    "pdfjs-dist",
    "xlsx",
    "papaparse",
    "csv-parser",
    "fast-csv",
    "file-type",
    "mime",
    "mime-types",
    "archiver",
    "adm-zip",
    "tar",
    "left-pad",
    "is-array",
    "is-promise",
    "ms",
    "inherits",
    "object-assign",
];

const PYPI_POPULAR: &[&str] = &[
    "requests",
    "urllib3",
    "setuptools",
    "pip",
    "wheel",
    "certifi",
    "charset-normalizer",
    "idna",
    "six",
    "packaging",
    "numpy",
    "pandas",
    "scipy",
    "scikit-learn",
    "matplotlib",
    "seaborn",
    "plotly",
    "bokeh",
    "altair",
    "statsmodels",
    "django",
    "flask",
    "werkzeug",
    "flask-sqlalchemy",
    "flask-login",
    "djangorestframework",
    "fastapi",
    "starlette",
    "uvicorn",
    "gunicorn",
    "tornado",
    "sanic",
    "sqlalchemy",
    "alembic",
    "psycopg2-binary",
    "pymysql",
    "pymongo",
    "redis",
    "elasticsearch",
    "opensearch-py",
    "celery",
    "kombu",
    "billiard",
    "boto3",
    "botocore",
    "azure-core",
    "azure-storage-blob",
    "google-api-python-client",
    "google-auth",
    "google-cloud-storage",
    "grpcio",
    "grpcio-tools",
    "protobuf",
    "pydantic",
    "typing-extensions",
    "attrs",
    "cattrs",
    "marshmallow",
    "click",
    "typer",
    "rich",
    "colorama",
    "tqdm",
    "pytest",
    "pytest-cov",
    "pytest-asyncio",
    "coverage",
    "tox",
    "nox",
    "virtualenv",
    "pipenv",
    "poetry",
    "hatch",
    "build",
    "twine",
    "setuptools-scm",
    "black",
    "isort",
    "flake8",
    "pylint",
    "ruff",
    "mypy",
    "bandit",
    "pre-commit",
    "sphinx",
    "mkdocs",
    "jinja2",
    "pyyaml",
    "toml",
    "tomli",
    "python-dotenv",
    "python-dateutil",
    "pytz",
    "tzdata",
    "more-itertools",
    "cachetools",
    "retrying",
    "tenacity",
    "httpx",
    "aiohttp",
    "aiofiles",
    "websockets",
    "websocket-client",
    "anyio",
    "trio",
    "greenlet",
    "gevent",
    "pillow",
    "opencv-python",
    "imageio",
    "scikit-image",
    "torch",
    "tensorflow",
    "keras",
    "transformers",
    "datasets",
    "tokenizers",
    "sentencepiece",
    "accelerate",
    "safetensors",
    "huggingface-hub",
    "openai",
    "anthropic",
    "langchain",
    "llama-index",
    "beautifulsoup4",
    "lxml",
    "html5lib",
    "soupsieve",
    "markdown",
    "markupsafe",
    "pygments",
    "xmltodict",
    "python-docx",
    "openpyxl",
    "xlsxwriter",
    "xlrd",
    "pypdf",
    "pdfminer-six",
    "reportlab",
    "weasyprint",
    "cryptography",
    "pyopenssl",
    "bcrypt",
    "passlib",
    "pyjwt",
    "python-jose",
    "authlib",
    "oauthlib",
    "requests-oauthlib",
    "ansible",
    "docker",
    "kubernetes",
    "fabric",
    "paramiko",
    "netmiko",
    "psutil",
    "watchdog",
    "schedule",
    "apscheduler",
    "loguru",
    "structlog",
    "sentry-sdk",
    "prometheus-client",
    "statsd",
    "datadog",
    "msgpack",
    "orjson",
    "ujson",
    "simplejson",
    "jsonschema",
    "jsonlines",
    "avro",
    "thrift",
    "cython",
    "numpy-financial",
    "numba",
    "dask",
    "distributed",
    "polars",
    "pyarrow",
    "sqlmodel",
];

const CRATES_POPULAR: &[&str] = &[
    "serde",
    "serde_json",
    "serde_derive",
    "serde_yaml",
    "serde_bytes",
    "toml",
    "toml_edit",
    "tokio",
    "tokio-util",
    "tokio-stream",
    "tokio-test",
    "async-std",
    "futures",
    "futures-util",
    "futures-channel",
    "futures-core",
    "futures-executor",
    "pin-project",
    "pin-project-lite",
    "once_cell",
    "lazy_static",
    "anyhow",
    "thiserror",
    "eyre",
    "color-eyre",
    "log",
    "tracing",
    "tracing-subscriber",
    "tracing-core",
    "tracing-appender",
    "tracing-error",
    "env_logger",
    "simplelog",
    "clap",
    "clap_derive",
    "structopt",
    "bpaf",
    "argh",
    "regex",
    "regex-syntax",
    "regex-automata",
    "aho-corasick",
    "memchr",
    "bytes",
    "byteorder",
    "bitflags",
    "smallvec",
    "indexmap",
    "hashbrown",
    "itertools",
    "rayon",
    "crossbeam",
    "crossbeam-channel",
    "crossbeam-utils",
    "parking_lot",
    "dashmap",
    "chrono",
    "time",
    "humantime",
    "uuid",
    "rand",
    "rand_chacha",
    "rand_core",
    "getrandom",
    "libc",
    "windows-sys",
    "winapi",
    "cfg-if",
    "unicode-width",
    "unicode-segmentation",
    "unicode-normalization",
    "strsim",
    "heck",
    "syn",
    "quote",
    "proc-macro2",
    "proc-macro-error",
    "darling",
    "async-trait",
    "paste",
    "derive_more",
    "displaydoc",
    "num-traits",
    "num-integer",
    "num-bigint",
    "rust_decimal",
    "ordered-float",
    "approx",
    "statrs",
    "nalgebra",
    "ndarray",
    "reqwest",
    "hyper",
    "http",
    "http-body",
    "http-body-util",
    "h2",
    "tower",
    "tower-service",
    "tower-layer",
    "tower-http",
    "axum",
    "actix-web",
    "actix-rt",
    "actix-service",
    "actix-http",
    "rocket",
    "warp",
    "tide",
    "salvo",
    "poem",
    "tonic",
    "prost",
    "prost-types",
    "rustls",
    "native-tls",
    "openssl",
    "openssl-sys",
    "webpki",
    "rustls-pemfile",
    "rustls-pki-types",
    "url",
    "percent-encoding",
    "idna",
    "mime",
    "mime_guess",
    "headers",
    "cookie",
    "cookie_store",
    "hmac",
    "sha1",
    "sha2",
    "sha3",
    "md5",
    "digest",
    "hex",
    "base64",
    "data-encoding",
    "ring",
    "zeroize",
    "secrecy",
    "subtle",
    "constant_time_eq",
    "dirs",
    "directories",
    "home",
    "tempfile",
    "walkdir",
    "ignore",
    "glob",
    "globset",
    "pathdiff",
    "dunce",
    "fs2",
    "fs_err",
    "camino",
    "which",
    "shell-words",
    "shlex",
    "atty",
    "is-terminal",
    "terminal_size",
    "console",
    "indicatif",
    "dialoguer",
    "inquire",
    "crossterm",
    "ratatui",
    "colored",
    "owo-colors",
    "yansi",
    "nu-ansi-term",
    "termcolor",
    "anstream",
    "anstyle",
    "supports-color",
    "textwrap",
    "strip-ansi-escapes",
    "comfy-table",
    "prettytable-rs",
    "rustyline",
    "reedline",
    "csv",
    "quick-xml",
    "xml-rs",
    "roxmltree",
    "html5ever",
    "scraper",
    "select",
    "markdown",
    "comrak",
    "pulldown-cmark",
    "jsonwebtoken",
    "jwt-simple",
    "base64ct",
    "pem",
    "chrono-tz",
    "tar",
    "zip",
    "flate2",
    "brotli",
    "zstd",
    "lz4",
    "xz2",
    "bzip2",
    "snap",
    "bincode",
    "postcard",
    "rmp-serde",
    "ciborium",
    "bson",
    "sqlx",
    "rusqlite",
    "diesel",
    "diesel_derives",
    "sea-orm",
    "sea-query",
    "redis",
    "mongodb",
    "postgres",
    "tokio-postgres",
    "mysql_async",
    "deadpool",
    "r2d2",
    "bb8",
    "sled",
    "rocksdb",
    "tantivy",
    "wasm-bindgen",
    "wasm-bindgen-futures",
    "js-sys",
    "web-sys",
    "proptest",
    "quickcheck",
    "criterion",
    "insta",
    "pretty_assertions",
    "assert_cmd",
    "predicates",
    "mockall",
    "wiremock",
    "serial_test",
    "aws-config",
    "aws-sdk-s3",
    "aws-types",
    "object_store",
    "opentelemetry",
    "opentelemetry-sdk",
    "tracing-opentelemetry",
    "prometheus",
    "metrics",
    "sysinfo",
];

const RUBYGEMS_POPULAR: &[&str] = &[
    "rails",
    "rake",
    "bundler",
    "rspec",
    "sidekiq",
    "puma",
    "nokogiri",
    "devise",
    "faraday",
    "sinatra",
    "capybara",
    "activerecord",
    "activesupport",
    "actionpack",
    "actionview",
    "activemodel",
    "activejob",
    "actionmailer",
    "railties",
    "json",
    "minitest",
    "rubocop",
    "pg",
    "redis",
    "httparty",
    "factory_bot",
    "faker",
    "parallel",
    "thor",
    "concurrent-ruby",
    "i18n",
    "tzinfo",
    "multi_json",
    "addressable",
    "mime-types",
    "rack",
    "rack-test",
    "unicorn",
    "thin",
    "passenger",
    "omniauth",
    "oauth2",
    "jwt",
    "bcrypt",
    "kaminari",
    "will_paginate",
    "carrierwave",
    "paperclip",
    "shrine",
    "delayed_job",
    "resque",
    "whenever",
    "grape",
    "jbuilder",
    "active_model_serializers",
    "fast_jsonapi",
    "blueprinter",
    "pundit",
    "cancancan",
    "rolify",
    "simple_form",
    "haml",
    "slim",
    "erubi",
    "tilt",
    "sassc",
    "sass-rails",
    "webpacker",
    "bootsnap",
    "spring",
    "listen",
    "ffi",
    "mysql2",
    "sqlite3",
    "sequel",
    "loofah",
    "crass",
    "websocket-driver",
    "websocket-extensions",
    "mail",
    "net-smtp",
    "net-imap",
    "net-pop",
    "timeout",
    "uri",
    "logger",
    "digest",
    "openssl",
    "bigdecimal",
    "csv",
    "date",
    "psych",
    "racc",
    "io-console",
    "rexml",
    "strscan",
];

const GO_POPULAR: &[&str] = &[
    "github.com/gin-gonic/gin",
    "github.com/gorilla/mux",
    "github.com/gorilla/websocket",
    "github.com/spf13/cobra",
    "github.com/spf13/viper",
    "github.com/spf13/pflag",
    "github.com/stretchr/testify",
    "github.com/sirupsen/logrus",
    "google.golang.org/grpc",
    "google.golang.org/protobuf",
    "github.com/golang/protobuf",
    "github.com/go-sql-driver/mysql",
    "github.com/lib/pq",
    "github.com/redis/go-redis/v9",
    "github.com/prometheus/client_golang",
    "github.com/prometheus/client_model",
    "github.com/pkg/errors",
    "github.com/jinzhu/gorm",
    "gorm.io/gorm",
    "github.com/labstack/echo/v4",
    "github.com/labstack/gommon",
    "github.com/urfave/cli/v2",
    "go.uber.org/zap",
    "go.uber.org/multierr",
    "golang.org/x/net",
    "golang.org/x/crypto",
    "golang.org/x/sys",
    "golang.org/x/sync",
    "golang.org/x/text",
    "golang.org/x/time",
    "golang.org/x/oauth2",
    "golang.org/x/mod",
    "golang.org/x/tools",
    "golang.org/x/term",
    "golang.org/x/exp",
    "github.com/google/uuid",
    "github.com/golang-jwt/jwt/v5",
    "github.com/dgrijalva/jwt-go",
    "gopkg.in/yaml.v3",
    "github.com/pelletier/go-toml/v2",
    "github.com/fsnotify/fsnotify",
    "github.com/hashicorp/hcl",
    "github.com/docker/docker",
    "k8s.io/client-go",
    "k8s.io/apimachinery",
    "github.com/aws/aws-sdk-go-v2",
    "github.com/aws/aws-sdk-go",
    "github.com/go-git/go-git/v5",
];

const PACKAGIST_POPULAR: &[&str] = &[
    "symfony/console",
    "laravel/framework",
    "guzzlehttp/guzzle",
    "monolog/monolog",
    "phpunit/phpunit",
    "doctrine/orm",
    "doctrine/dbal",
    "twig/twig",
    "symfony/http-foundation",
    "symfony/http-kernel",
    "symfony/event-dispatcher",
    "symfony/dependency-injection",
    "symfony/routing",
    "symfony/yaml",
    "symfony/filesystem",
    "symfony/finder",
    "symfony/process",
    "symfony/config",
    "symfony/cache",
    "symfony/serializer",
    "symfony/validator",
    "symfony/translation",
    "symfony/var-dumper",
    "symfony/polyfill-mbstring",
    "symfony/polyfill-intl-normalizer",
    "symfony/polyfill-php80",
    "nesbot/carbon",
    "vlucas/phpdotenv",
    "ramsey/uuid",
    "league/flysystem",
    "league/csv",
    "league/commonmark",
    "league/oauth2-client",
    "laravel/sanctum",
    "laravel/tinker",
    "laravel/ui",
    "spatie/laravel-permission",
    "spatie/laravel-query-builder",
    "intervention/image",
    "barryvdh/laravel-debugbar",
    "larastan/larastan",
    "phpstan/phpstan",
    "vimeo/psalm",
    "squizlabs/php_codesniffer",
    "friendsofphp/php-cs-fixer",
    "mockery/mockery",
    "fakerphp/faker",
    "phpspec/prophecy",
    "composer/pcre",
    "composer/semver",
    "composer/xdebug-handler",
    "composer/installers",
    "psr/log",
    "psr/http-message",
    "psr/http-client",
    "psr/simple-cache",
    "psr/container",
];

const NUGET_POPULAR: &[&str] = &[
    "newtonsoft.json",
    "serilog",
    "nlog",
    "dapper",
    "automapper",
    "fluentvalidation",
    "polly",
    "swashbuckle.aspnetcore",
    "microsoft.extensions.logging",
    "microsoft.entityframeworkcore",
    "system.text.json",
    "mediatr",
    "hangfire",
    "quartz",
    "restsharp",
    "humanizer",
    "csvhelper",
    "xunit",
    "nunit",
    "moq",
    "coverlet.collector",
    "microsoft.net.test.sdk",
    "fluentassertions",
    "microsoft.aspnetcore.mvc",
    "microsoft.aspnetcore.authentication.jwtbearer",
    "microsoft.extensions.dependencyinjection",
    "microsoft.extensions.configuration",
    "microsoft.extensions.hosting",
    "microsoft.extensions.caching.memory",
    "system.data.sqlclient",
    "microsoft.data.sqlclient",
    "npgsql",
    "mysql.data",
    "stackexchange.redis",
    "microsoft.azure.storage.blob",
    "azure.storage.blobs",
    "azure.identity",
    "grpc.net.client",
    "google.protobuf",
    "system.reactive",
    "reactiveui",
    "mahapps.metro",
    "materialdesignthemes",
    "nsubstitute",
    "fakeiteasy",
    "autofac",
    "simpleinjector",
    "unity",
    "castle.core",
    "benchmarkdotnet",
    "serilog.sinks.console",
    "serilog.sinks.file",
    "serilog.aspnetcore",
    "serilog.sinks.seq",
];

const HACKAGE_POPULAR: &[&str] = &[
    "aeson",
    "text",
    "bytestring",
    "containers",
    "vector",
    "lens",
    "mtl",
    "transformers",
    "parsec",
    "megaparsec",
    "conduit",
    "servant",
    "yesod",
    "warp",
    "wai",
    "attoparsec",
    "async",
    "stm",
    "quickcheck",
    "hspec",
    "optparse-applicative",
    "pandoc",
    "http-client",
    "http-conduit",
    "persistent",
    "unordered-containers",
    "cassava",
    "tasty",
    "cryptonite",
];

const MAVEN_POPULAR: &[&str] = &[
    "com.google.guava:guava",
    "org.apache.commons:commons-lang3",
    "com.fasterxml.jackson.core:jackson-databind",
    "com.fasterxml.jackson.core:jackson-core",
    "org.slf4j:slf4j-api",
    "ch.qos.logback:logback-classic",
    "org.junit.jupiter:junit-jupiter",
    "org.springframework.boot:spring-boot-starter",
    "io.netty:netty-all",
    "com.google.code.gson:gson",
    "org.mockito:mockito-core",
    "org.apache.httpcomponents.client5:httpclient5",
    "org.apache.logging.log4j:log4j-core",
    "com.squareup.okhttp3:okhttp",
    "commons-io:commons-io",
    "org.jetbrains.kotlin:kotlin-stdlib",
];

const HEX_POPULAR: &[&str] = &[
    "phoenix",
    "ecto",
    "plug",
    "jason",
    "req",
    "finch",
    "tesla",
    "oban",
    "live_view",
    "phoenix_live_view",
    "absinthe",
    "broadway",
    "swoosh",
    "postgrex",
    "cowboy",
    "bandit",
    "decimal",
    "nimble_options",
    "telemetry",
    "ex_doc",
];

const PUB_POPULAR: &[&str] = &[
    "http",
    "dio",
    "provider",
    "riverpod",
    "bloc",
    "flutter_bloc",
    "freezed",
    "json_annotation",
    "intl",
    "path_provider",
    "shared_preferences",
    "go_router",
    "flutter_riverpod",
    "get_it",
    "uuid",
    "collection",
    "shelf",
    "drift",
    "mockito",
];

const CONAN_POPULAR: &[&str] = &[
    "boost",
    "openssl",
    "zlib",
    "fmt",
    "spdlog",
    "nlohmann_json",
    "catch2",
    "gtest",
    "eigen",
    "protobuf",
    "grpc",
    "curl",
    "sqlite3",
    "libpng",
    "zstd",
    "libjpeg",
    "libxml2",
    "sdl",
    "opencv",
];

const VCPKG_POPULAR: &[&str] = &[
    "boost",
    "openssl",
    "zlib",
    "fmt",
    "spdlog",
    "nlohmann-json",
    "catch2",
    "gtest",
    "eigen3",
    "protobuf",
    "grpc",
    "curl",
    "sqlite3",
    "libpng",
    "zstd",
    "libjpeg-turbo",
    "libxml2",
    "sdl2",
    "opencv4",
];

const OPAM_POPULAR: &[&str] = &[
    "dune",
    "core",
    "base",
    "lwt",
    "cohttp",
    "yojson",
    "cmdliner",
    "ppx_deriving",
    "alcotest",
    "menhir",
    "dream",
    "eio",
    "utop",
    "ocamlformat",
    "ocaml-lsp-server",
    "ppx_jane",
    "angstrom",
    "cstruct",
    "zarith",
];

#[derive(Debug)]
struct PopularEntry {
    raw: &'static str,
    canonical: String,
    skeleton: Vec<char>,
    separatorless: String,
    char_len: usize,
}

impl PopularEntry {
    fn new(ecosystem: &str, raw: &'static str) -> Self {
        let canonical = canonical_name(ecosystem, raw);
        let skeleton: Vec<char> = canonical.chars().collect();
        let separatorless = separatorless(&canonical);
        let char_len = skeleton.len();
        Self {
            raw,
            canonical,
            skeleton,
            separatorless,
            char_len,
        }
    }
}

static NPM_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static PYPI_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static CRATES_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static RUBYGEMS_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static GO_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static PACKAGIST_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static NUGET_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static HACKAGE_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static MAVEN_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static HEX_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static PUB_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static CONAN_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static VCPKG_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();
static OPAM_TABLE: OnceLock<Vec<PopularEntry>> = OnceLock::new();

fn table_for(
    lock: &'static OnceLock<Vec<PopularEntry>>,
    ecosystem: &str,
    popular: &'static [&'static str],
) -> &'static [PopularEntry] {
    lock.get_or_init(|| {
        popular
            .iter()
            .copied()
            .map(|name| PopularEntry::new(ecosystem, name))
            .collect()
    })
}

fn popular_table(ecosystem: &str) -> Option<&'static [PopularEntry]> {
    match ecosystem.to_ascii_lowercase().as_str() {
        "npm" | "node" | "javascript" | "js" => Some(table_for(&NPM_TABLE, "npm", NPM_POPULAR)),
        "pypi" | "python" | "pip" => Some(table_for(&PYPI_TABLE, "pypi", PYPI_POPULAR)),
        "crates" | "cargo" | "rust" => Some(table_for(&CRATES_TABLE, "crates", CRATES_POPULAR)),
        "rubygems" | "ruby" | "gem" => {
            Some(table_for(&RUBYGEMS_TABLE, "rubygems", RUBYGEMS_POPULAR))
        }
        "go" | "golang" => Some(table_for(&GO_TABLE, "go", GO_POPULAR)),
        "packagist" | "php" | "composer" => {
            Some(table_for(&PACKAGIST_TABLE, "packagist", PACKAGIST_POPULAR))
        }
        "nuget" | "dotnet" | "csharp" => Some(table_for(&NUGET_TABLE, "nuget", NUGET_POPULAR)),
        "hackage" => Some(table_for(&HACKAGE_TABLE, "hackage", HACKAGE_POPULAR)),
        "maven" => Some(table_for(&MAVEN_TABLE, "maven", MAVEN_POPULAR)),
        "hex" => Some(table_for(&HEX_TABLE, "hex", HEX_POPULAR)),
        "pub" => Some(table_for(&PUB_TABLE, "pub", PUB_POPULAR)),
        "conan" => Some(table_for(&CONAN_TABLE, "conan", CONAN_POPULAR)),
        "vcpkg" => Some(table_for(&VCPKG_TABLE, "vcpkg", VCPKG_POPULAR)),
        "opam" => Some(table_for(&OPAM_TABLE, "opam", OPAM_POPULAR)),
        _ => None,
    }
}

/// Optimal String Alignment (Damerau-Levenshtein) distance: like
/// Levenshtein, but an adjacent character transposition costs 1.
fn osa_distance(
    a: &[char],
    b: &[char],
    prev2: &mut Vec<usize>,
    prev: &mut Vec<usize>,
    cur: &mut Vec<usize>,
) -> usize {
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let width = b.len() + 1;
    for j in 0..width {
        prev2[j] = 0;
        prev[j] = j;
        cur[j] = 0;
    }
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let substitution = prev[j - 1] + usize::from(a[i - 1] != b[j - 1]);
            let deletion = prev[j] + 1;
            let insertion = cur[j - 1] + 1;
            cur[j] = substitution.min(deletion).min(insertion);
            if i > 1
                && j > 1
                && a[i - 1] == b[j - 2]
                && a[i - 2] == b[j - 1]
                && prev2[j - 2] + 1 < cur[j]
            {
                cur[j] = prev2[j - 2] + 1;
            }
        }
        std::mem::swap(prev2, prev);
        std::mem::swap(prev, cur);
    }
    prev[b.len()]
}

fn pep503_normalize(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_separator = false;
    for c in name.chars().flat_map(char::to_lowercase) {
        let separator = matches!(c, '-' | '_' | '.');
        if separator {
            if !last_separator {
                out.push('-');
            }
        } else {
            out.push(c);
        }
        last_separator = separator;
    }
    out
}

fn ascii_confusable(c: char) -> Option<char> {
    match c {
        'а' | 'α' => Some('a'),
        'е' | 'ε' => Some('e'),
        'о' | 'ο' => Some('o'),
        'р' | 'ρ' => Some('p'),
        'с' | 'ϲ' => Some('c'),
        'х' | 'χ' => Some('x'),
        'і' | 'ι' => Some('i'),
        'у' | 'υ' => Some('y'),
        'к' | 'κ' => Some('k'),
        'т' | 'τ' => Some('t'),
        'ѕ' => Some('s'),
        'һ' => Some('h'),
        'ӏ' => Some('l'),
        'ј' => Some('j'),
        'ԁ' => Some('d'),
        // NFKC folds the fullwidth forms onto printable ASCII.
        '\u{FF01}'..='\u{FF5E}' => {
            char::from_u32(u32::from(c) - 0xFEE0).map(|ascii| ascii.to_ascii_lowercase())
        }
        _ => None,
    }
}

fn fold_confusables(name: &str) -> String {
    name.chars()
        .map(|c| {
            if let Some(mapped) = ascii_confusable(c) {
                return mapped;
            }
            let mut lower = c.to_lowercase();
            if let (Some(first), None) = (lower.next(), lower.next())
                && let Some(mapped) = ascii_confusable(first)
            {
                return mapped;
            }
            c
        })
        .collect()
}

fn canonical_name_unfolded(ecosystem: &str, name: &str) -> String {
    let trimmed = name.trim();
    match ecosystem.to_ascii_lowercase().as_str() {
        "pypi" | "python" | "pip" => pep503_normalize(trimmed),
        // Go module paths are case-sensitive; keep them verbatim.
        "go" | "golang" => trimmed.to_owned(),
        _ => trimmed.to_ascii_lowercase(),
    }
}

fn canonical_name(ecosystem: &str, name: &str) -> String {
    fold_confusables(&canonical_name_unfolded(ecosystem, name))
}

fn separatorless(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .collect()
}

fn reversed_hyphen_parts(name: &str) -> Option<String> {
    let parts: Vec<&str> = name
        .split(['-', '_'])
        .filter(|part| !part.is_empty())
        .collect();
    if parts.len() < 2 {
        return None;
    }
    let mut reversed = parts;
    reversed.reverse();
    Some(reversed.join("-"))
}

const COMBOSQUAT_SUFFIXES: &[&str] = &[
    "utils", "official", "helper", "sdk", "cli", "core", "dev", "js", "py", "rs",
];
const COMBOSQUAT_PREFIXES: &[&str] = &["py", "node", "rust", "python", "go"];

fn combosquat_target(candidate: &str, canonical_popular: &[PopularEntry]) -> Option<&'static str> {
    for entry in canonical_popular {
        let canonical = entry.canonical.as_str();
        for separator in ['-', '_'] {
            for prefix in COMBOSQUAT_PREFIXES {
                let prefix_len = prefix.len() + 1;
                if candidate.len() == prefix_len + canonical.len()
                    && candidate.starts_with(prefix)
                    && candidate.as_bytes().get(prefix.len()) == Some(&(separator as u8))
                    && candidate.ends_with(canonical)
                {
                    return Some(entry.raw);
                }
            }
            for suffix in COMBOSQUAT_SUFFIXES {
                let suffix_len = suffix.len() + 1;
                if candidate.len() == canonical.len() + suffix_len
                    && candidate.starts_with(canonical)
                    && candidate.as_bytes().get(canonical.len()) == Some(&(separator as u8))
                    && candidate.ends_with(suffix)
                {
                    return Some(entry.raw);
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TyposquatMatchKind {
    Separator,
    Reversed,
    Combosquat,
    Homoglyph,
    EditDistance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TyposquatMatch {
    pub target: &'static str,
    pub kind: TyposquatMatchKind,
}

/// Official or long-established companions whose names look like combosquats.
/// Add a name only when the upstream project publishes it.
fn is_known_companion(ecosystem: &str, canonical: &str) -> bool {
    match ecosystem.to_ascii_lowercase().as_str() {
        "npm" | "node" | "javascript" | "js" => matches!(
            canonical,
            "ajv-cli"
                | "babel-cli"
                | "babel-core"
                | "eslint-utils"
                | "gatsby-cli"
                | "jasmine-core"
                | "jest-cli"
                | "karma-cli"
                | "postcss-cli"
        ),
        "pypi" | "python" | "pip" => canonical == "pydantic-core",
        // crates.io treats `-` and `_` as the same name.
        "crates" | "cargo" | "rust" => matches!(
            canonical.replace('-', "_").as_str(),
            "serde_core" | "rayon_core" | "time_core"
        ),
        _ => false,
    }
}

/// Return the popular package that `package` suspiciously resembles, if any.
///
/// Exact matches (including PEP 503 normalization for Python) are never
/// flagged. Separator-only differences remain detections for ecosystems where
/// `-` and `_` identify distinct packages, because that is a real typosquatting
/// vector there.
pub fn find_typosquat_match(ecosystem: &str, package: &str) -> Option<TyposquatMatch> {
    let canonical_popular = popular_table(ecosystem)?;
    let raw_candidate = canonical_name_unfolded(ecosystem, package);
    if raw_candidate.chars().count() < 4 || raw_candidate.is_empty() {
        return None;
    }
    let candidate = fold_confusables(&raw_candidate);
    let homoglyph_folded = candidate != raw_candidate;

    if is_known_companion(ecosystem, &raw_candidate)
        || canonical_popular
            .iter()
            .any(|entry| entry.canonical == raw_candidate)
    {
        return None;
    }

    if homoglyph_folded
        && let Some(entry) = canonical_popular
            .iter()
            .find(|entry| entry.canonical == candidate)
    {
        return Some(TyposquatMatch {
            target: entry.raw,
            kind: TyposquatMatchKind::Homoglyph,
        });
    }

    let candidate_separatorless = separatorless(&candidate);
    if let Some(entry) = canonical_popular
        .iter()
        .find(|entry| entry.separatorless == candidate_separatorless)
    {
        return Some(TyposquatMatch {
            target: entry.raw,
            kind: if homoglyph_folded {
                TyposquatMatchKind::Homoglyph
            } else {
                TyposquatMatchKind::Separator
            },
        });
    }

    if let Some(name) = combosquat_target(&candidate, canonical_popular) {
        return Some(TyposquatMatch {
            target: name,
            kind: TyposquatMatchKind::Combosquat,
        });
    }

    if let Some(reversed) = reversed_hyphen_parts(&candidate)
        && let Some(entry) = canonical_popular
            .iter()
            .find(|entry| entry.canonical == reversed)
    {
        return Some(TyposquatMatch {
            target: entry.raw,
            kind: TyposquatMatchKind::Reversed,
        });
    }

    let candidate_len = candidate.chars().count();
    let candidate_chars: Vec<char> = candidate.chars().collect();
    let max_popular_len = canonical_popular
        .iter()
        .map(|entry| entry.char_len)
        .max()
        .unwrap_or(0);
    let mut prev2 = vec![0; max_popular_len + 1];
    let mut prev = vec![0; max_popular_len + 1];
    let mut cur = vec![0; max_popular_len + 1];
    let mut best: Option<(&'static str, usize)> = None;
    for entry in canonical_popular {
        let popular_len = entry.char_len;
        let threshold = if candidate_len >= 7 && popular_len >= 7 {
            2
        } else {
            1
        };
        // Cheap prefilter: the OSA distance can never be smaller than the
        // length difference.
        if popular_len.abs_diff(candidate_len) > threshold {
            continue;
        }
        let distance = osa_distance(
            &candidate_chars,
            &entry.skeleton,
            &mut prev2,
            &mut prev,
            &mut cur,
        );
        if distance <= threshold {
            match best {
                Some((_, best_distance)) if best_distance <= distance => {}
                _ => best = Some((entry.raw, distance)),
            }
        }
    }
    best.map(|(name, _)| TyposquatMatch {
        target: name,
        kind: if homoglyph_folded {
            TyposquatMatchKind::Homoglyph
        } else {
            TyposquatMatchKind::EditDistance
        },
    })
}

/// Return the popular package that `package` suspiciously resembles, if any.
pub fn find_typosquat_target(ecosystem: &str, package: &str) -> Option<&'static str> {
    find_typosquat_match(ecosystem, package).map(|m| m.target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn additional_ecosystems_detect_typos_and_accept_exact_names() {
        for (ecosystem, typo, popular) in [
            ("hackage", "aeosn", "aeson"),
            ("maven", "com.google.guava:guvaa", "com.google.guava:guava"),
            ("hex", "pheonix", "phoenix"),
            ("pub", "rivperod", "riverpod"),
            ("conan", "nlohman_json", "nlohmann_json"),
            ("vcpkg", "eiegn3", "eigen3"),
            ("opam", "yojsno", "yojson"),
        ] {
            assert_eq!(
                find_typosquat_target(ecosystem, typo),
                Some(popular),
                "{ecosystem}"
            );
            assert_eq!(
                find_typosquat_target(ecosystem, popular),
                None,
                "{ecosystem}"
            );
        }
    }
}
