# Changelog

All notable improvements to GoServe are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- README.md file with complete documentation
- LICENSE file (MIT)
- This CHANGELOG file

### Changed
- Refactor configuration handling to support JSON and environment variables
- Improve rate limiting and Cloudflare IP management
- Update module path from polarysfoundation to orislabsdev
- Improve TLS certificate and domain handling
- Add security headers in middleware
- Improve static file handling with dynamic CORS
- Add API-only mode (no static serving)
- Add configurable API path via api_path / API_PATH

### Fixed
- Remove unused code and unnecessary middleware
- Fix security key handling

## [0.1.0] - 2026-07-21

### Added
- HTTP/HTTPS server with reverse proxy
- Static file server for SPAs
- WebSocket proxy
- Rate limiting by IP
- Cloudflare IP filtering
- Automatic TLS with Let's Encrypt (autocert)
- Support for manual TLS certificates
- gzip compression
- Security headers
- Configurable CORS for development and production
- Configuration via JSON or environment variables
- Makefile for build and execution
