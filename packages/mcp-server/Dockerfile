# SPDX-License-Identifier: Apache-2.0
# Read-only, zero-dependency MCP server container for @8thguard/mcp-server
FROM node:22-alpine

WORKDIR /app

COPY package.json bin.mjs server.mjs server.json README.md LICENSE NOTICE ./
COPY lib/ ./lib/

USER node

ENTRYPOINT ["node", "/app/bin.mjs"]
