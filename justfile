_default:
  @just --list

alias ulf := update-lock-files

# Install workspace tools and toolchains.
@toolchains:
  cargo install --quiet --locked cargo-rbmt@$(grep "^rbmt\.version" {{justfile_directory()}}/Cargo.toml | cut -d'"' -f2)
  RBMT_LOG_LEVEL=progress cargo rbmt toolchains

# Run cargo-rbmt with given args.
@rbmt *args: toolchains
  RBMT_LOG_LEVEL=progress cargo rbmt {{args}}

# Lint everything.
@lint: (rbmt "lint")

# Test on stable with recent deps.
@test: (rbmt "test")

# Update the recent and minimal dependencies.
@update-lock-files: (rbmt "lock")
