# SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
#
# SPDX-License-Identifier: CC0-1.0

# Quality checks and automation for Wallet PKI Tool
# Run 'just' to see available commands

maven_opts := "--batch-mode --no-transfer-progress --errors -Dstyle.color=always"

# Color variables
CYAN_BOLD := "\\033[1;36m"
GREEN := "\\033[1;32m"
BLUE := "\\033[1;34m"
NC := "\\033[0m"

# ==================================================================================== #
# DEFAULT - Show available recipes
# ==================================================================================== #

# Display available recipes
default:
    @printf "{{ CYAN_BOLD }} Wallet PKI Tool{{ NC }}\n\n"
    @printf "Quick start: {{ GREEN }}just install{{ NC }} | {{ BLUE }}just verify{{ NC }}\n\n"
    @just --list --unsorted

# ==================================================================================== #
# SETUP - Development environment setup
# ==================================================================================== #

# ▪ Install devtools and tools
[group('setup')]
install: tools-install npm-install

# ▪ Install the pinned development tools
[group('setup')]
setup-devtools:
    @mise install

# Check required tools are installed
[group('setup')]
check-tools:
    @mise exec -- nanolinter check-tools --required-for-plan

# Install tools via mise
[group('setup')]
tools-install:
    @mise install

# Install npm dependencies (for prettier XML)
[group('setup')]
npm-install:
    npm ci --include=dev

# ==================================================================================== #
# VERIFY - Quality assurance
# ==================================================================================== #

# ▪ Run all checks (linters + tests)
[group('verify')]
verify: check-tools
    @mise exec -- nanolinter verify
    @just test

# ==================================================================================== #
# LINT - Code quality checks
# ==================================================================================== #

# ▪ Run all linters with summary
[group('lint')]
lint-all:
    @mise exec -- nanolinter verify

# Validate version control
[group('lint')]
lint-version-control:
    @mise exec -- nanolinter lint version-control

# Validate commit messages
[group('lint')]
lint-commits:
    @mise exec -- nanolinter lint commits

# Scan for secrets
[group('lint')]
lint-secrets:
    @mise exec -- nanolinter lint secrets

# Lint YAML files
[group('lint')]
lint-yaml:
    @mise exec -- nanolinter lint yaml

# Lint markdown files
[group('lint')]
lint-markdown:
    @mise exec -- nanolinter lint markdown

# Lint shell scripts
[group('lint')]
lint-shell:
    @mise exec -- nanolinter lint shell

# Check shell formatting
[group('lint')]
lint-shell-fmt:
    @mise exec -- nanolinter lint shell-format

# Lint GitHub Actions
[group('lint')]
lint-actions:
    @mise exec -- nanolinter lint actions

# Check license compliance
[group('lint')]
lint-license:
    @mise exec -- nanolinter lint license

# Lint XML files
[group('lint')]
lint-xml:
    @mise exec -- nanolinter lint xml

# Lint Java code (all: checkstyle, pmd, spotbugs)
[group('lint')]
lint-java:
    @mise exec -- nanolinter lint java

# Lint Java - checkstyle only
[group('lint')]
lint-java-checkstyle:
    @mise exec -- nanolinter lint java-checkstyle

# Lint Java - pmd only
[group('lint')]
lint-java-pmd:
    @mise exec -- nanolinter lint java-pmd

# Lint Java - spotbugs only
[group('lint')]
lint-java-spotbugs:
    @mise exec -- nanolinter lint java-spotbugs

# Check Java formatting
[group('lint')]
lint-java-fmt:
    @mise exec -- nanolinter lint java-format

# Lint container files (Containerfile)
[group('lint')]
lint-container:
    @mise exec -- nanolinter lint container
# Lint Node - prettier check only
[group('lint')]
lint-node-format:
    @mise exec -- nanolinter lint node-format

# ==================================================================================== #
# LINT-FIX - Auto-fix code issues
# ==================================================================================== #

# ▪ Fix all auto-fixable issues
[group('lint-fix')]
lint-fix: lint-yaml-fix lint-markdown-fix lint-shell-fmt-fix lint-java-fmt-fix lint-node-format-fix
    #!/usr/bin/env bash
    set -euo pipefail
    printf '%s\n' "All auto-fixes completed"

# Fix YAML formatting
[group('lint-fix')]
lint-yaml-fix:
    @mise exec -- nanolinter lint yaml --fix

# Fix markdown formatting
[group('lint-fix')]
lint-markdown-fix:
    @mise exec -- nanolinter lint markdown --fix

# Fix shell formatting
[group('lint-fix')]
lint-shell-fmt-fix:
    @mise exec -- nanolinter lint shell-format --fix

# Fix Java formatting
[group('lint-fix')]
lint-java-fmt-fix:
    @mise exec -- nanolinter lint java-format --fix

# Fix Node formatting
[group('lint-fix')]
lint-node-format-fix:
    @mise exec -- nanolinter lint node-format --fix
# ==================================================================================== #
# TEST - Run tests
# ==================================================================================== #

# ▪ Run tests
[group('test')]
test:
    @mise exec -- mvn --batch-mode --no-transfer-progress test

# ==================================================================================== #
# BUILD - Build project
# ==================================================================================== #

# ▪ Build project
[group('build')]
build:
    #!/usr/bin/env bash
    set -euo pipefail
    printf '%s\n' "Building" "mvn install -DskipTests"
    mvn {{ maven_opts }} install -DskipTests
    printf '%s\n' "Build completed"

# Clean build artifacts
[group('build')]
clean:
    #!/usr/bin/env bash
    set -euo pipefail
    printf '%s\n' "Cleaning" "mvn clean"
    mvn clean
    printf '%s\n' "Clean completed"

# ==================================================================================== #
# INTERNAL
# ==================================================================================== #
