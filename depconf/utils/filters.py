"""Package name filtering and heuristics."""

from typing import Optional

# Node.js built-in modules
NODE_BUILTINS = frozenset([
    "assert", "async_hooks", "buffer", "child_process", "cluster", "console",
    "constants", "crypto", "dgram", "diagnostics_channel", "dns", "domain",
    "events", "fs", "http", "http2", "https", "inspector", "module", "net",
    "os", "path", "perf_hooks", "process", "punycode", "querystring", "readline",
    "repl", "stream", "string_decoder", "sys", "timers", "tls", "trace_events",
    "tty", "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib",
    # Node prefixed versions
    "node:fs", "node:path", "node:http", "node:https", "node:url", "node:util",
    "node:stream", "node:crypto", "node:buffer", "node:events", "node:os",
    "node:child_process", "node:worker_threads", "node:net", "node:tls",
])

# Known public scopes - definitely not internal
KNOWN_PUBLIC_SCOPES = frozenset([
    "@babel", "@types", "@angular", "@vue", "@react", "@emotion", "@mui",
    "@testing-library", "@storybook", "@typescript-eslint", "@eslint",
    "@rollup", "@vitejs", "@svelte", "@nestjs", "@prisma", "@trpc",
    "@tanstack", "@reduxjs", "@apollo", "@graphql", "@aws-sdk", "@azure",
    "@google-cloud", "@firebase", "@supabase", "@vercel", "@next",
    "@remix-run", "@astro", "@nuxt", "@chakra-ui", "@radix-ui", "@headlessui",
])

# Top npm packages - very likely public
TOP_PACKAGES = frozenset([
    "react", "react-dom", "lodash", "axios", "express", "moment", "chalk",
    "commander", "debug", "uuid", "async", "request", "bluebird", "underscore",
    "prop-types", "classnames", "webpack", "babel-core", "typescript", "jquery",
    "vue", "angular", "rxjs", "redux", "mobx", "styled-components", "emotion",
    "tailwindcss", "postcss", "sass", "less", "dayjs", "date-fns", "luxon",
    "yup", "zod", "joi", "ajv", "ramda", "immutable", "immer", "zustand",
    "jotai", "recoil", "valtio", "next", "nuxt", "gatsby", "vite", "esbuild",
    "rollup", "parcel", "turbo", "nx", "lerna", "pnpm", "yarn", "npm",
    "eslint", "prettier", "jest", "mocha", "chai", "vitest", "cypress",
    "playwright", "puppeteer", "selenium", "supertest", "nock", "msw",
    "dotenv", "cross-env", "concurrently", "nodemon", "ts-node", "tsx",
    "fs-extra", "glob", "minimatch", "chokidar", "rimraf", "mkdirp",
    "yargs", "inquirer", "ora", "listr", "execa", "shelljs", "zx",
    "socket.io", "ws", "graphql", "apollo-server", "prisma", "sequelize",
    "mongoose", "typeorm", "knex", "pg", "mysql", "redis", "ioredis",
    "aws-sdk", "firebase", "stripe", "twilio", "sendgrid", "nodemailer",
    "passport", "jsonwebtoken", "bcrypt", "argon2", "helmet", "cors",
    "body-parser", "cookie-parser", "multer", "formidable", "sharp",
    "jimp", "canvas", "pdf-lib", "pdfkit", "xlsx", "csv-parser", "papaparse",
    "marked", "markdown-it", "highlight.js", "prismjs", "codemirror",
    "monaco-editor", "quill", "draft-js", "slate", "tiptap", "lexical",
])


def is_node_builtin(package_name: str) -> bool:
    """Check if package is a Node.js built-in module."""
    return package_name in NODE_BUILTINS


def is_known_public_scope(package_name: str) -> bool:
    """Check if package belongs to a known public scope."""
    if not package_name.startswith("@"):
        return False

    scope = package_name.split("/")[0]
    return scope in KNOWN_PUBLIC_SCOPES


def is_relative_import(package_name: str) -> bool:
    """Check if import is a relative path."""
    return package_name.startswith("./") or package_name.startswith("../")


def looks_internal(package_name: str, target_domain: Optional[str] = None) -> bool:
    """Check if package name looks like an internal package."""
    name_lower = package_name.lower()

    # Common internal naming patterns
    internal_patterns = ["internal", "private", "-core", "-common", "-shared", "-utils"]
    if any(pattern in name_lower for pattern in internal_patterns):
        return True

    # If we know the target domain, check for company prefix
    if target_domain:
        # Extract company name from domain (acme.com -> acme)
        company = target_domain.split(".")[0].lower()
        if name_lower.startswith(company) or name_lower.startswith(f"@{company}"):
            return True

    return False


def is_workspace_package(package_name: str) -> bool:
    """Check if package name looks like a monorepo workspace package.

    Conservative filtering - only catches very obvious workspace packages.
    Prefers false positives over false negatives for security.
    """
    name_lower = package_name.lower()

    # Handle scoped packages - check the package part after the scope
    if name_lower.startswith("@"):
        parts = name_lower.split("/")
        if len(parts) >= 2:
            name_lower = parts[1]

    # Only filter exact matches for very obvious workspace names
    obvious_workspace_names = {
        "example",  # @scope/example is almost always a workspace
        "root-workspace",  # Auto-generated
    }
    if name_lower in obvious_workspace_names:
        return True

    # Auto-generated workspace names (yarn/pnpm) - very specific pattern
    if name_lower.startswith("root-workspace-"):
        return True

    return False


def should_skip_package(package_name: str) -> bool:
    """Determine if a package should be skipped from analysis."""
    if not package_name or not isinstance(package_name, str):
        return True

    if is_relative_import(package_name):
        return True

    if is_node_builtin(package_name):
        return True

    if is_known_public_scope(package_name):
        return True

    # Check top packages (case-insensitive)
    if package_name.lower() in TOP_PACKAGES:
        return True

    # Filter workspace packages (common false positives)
    if is_workspace_package(package_name):
        return True

    return False
