-- OAuth 2.1 authorization for the embedded MCP endpoint (MCP_OAUTH_ENABLED).

-- CreateTable
CREATE TABLE "mcp_oauth_client" (
    "mcp_oauth_client_id" UUID NOT NULL,
    "client_id" VARCHAR(500) NOT NULL,
    "client_secret_hash" VARCHAR(128),
    "client_name" VARCHAR(255) NOT NULL,
    "client_uri" VARCHAR(2048),
    "redirect_uris" JSONB NOT NULL,
    "token_endpoint_auth_method" VARCHAR(50) NOT NULL,
    "metadata" JSONB NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(6),

    CONSTRAINT "mcp_oauth_client_pkey" PRIMARY KEY ("mcp_oauth_client_id")
);

-- CreateTable
CREATE TABLE "mcp_oauth_grant" (
    "mcp_oauth_grant_id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "mcp_oauth_client_id" UUID NOT NULL,
    "scope" VARCHAR(255) NOT NULL,
    "resource" VARCHAR(2048) NOT NULL,
    "last_used_at" TIMESTAMPTZ(6),
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "mcp_oauth_grant_pkey" PRIMARY KEY ("mcp_oauth_grant_id")
);

-- CreateTable
CREATE TABLE "mcp_oauth_code" (
    "mcp_oauth_code_id" UUID NOT NULL,
    "code_hash" VARCHAR(128) NOT NULL,
    "mcp_oauth_grant_id" UUID NOT NULL,
    "redirect_uri" VARCHAR(2048) NOT NULL,
    "code_challenge" VARCHAR(128) NOT NULL,
    "scope" VARCHAR(255) NOT NULL,
    "resource" VARCHAR(2048) NOT NULL,
    "expires_at" TIMESTAMPTZ(6) NOT NULL,
    "used_at" TIMESTAMPTZ(6),
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "mcp_oauth_code_pkey" PRIMARY KEY ("mcp_oauth_code_id")
);

-- CreateTable
CREATE TABLE "mcp_oauth_token" (
    "mcp_oauth_token_id" UUID NOT NULL,
    "token_hash" VARCHAR(128) NOT NULL,
    "type" VARCHAR(10) NOT NULL,
    "mcp_oauth_grant_id" UUID NOT NULL,
    "family_id" UUID NOT NULL,
    "scope" VARCHAR(255) NOT NULL,
    "resource" VARCHAR(2048) NOT NULL,
    "expires_at" TIMESTAMPTZ(6) NOT NULL,
    "used_at" TIMESTAMPTZ(6),
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "mcp_oauth_token_pkey" PRIMARY KEY ("mcp_oauth_token_id")
);

-- CreateIndex
CREATE UNIQUE INDEX "mcp_oauth_client_client_id_key" ON "mcp_oauth_client"("client_id");

-- CreateIndex
CREATE INDEX "mcp_oauth_client_created_at_idx" ON "mcp_oauth_client"("created_at");

-- CreateIndex
CREATE UNIQUE INDEX "mcp_oauth_grant_user_id_mcp_oauth_client_id_key" ON "mcp_oauth_grant"("user_id", "mcp_oauth_client_id");

-- CreateIndex
CREATE INDEX "mcp_oauth_grant_mcp_oauth_client_id_idx" ON "mcp_oauth_grant"("mcp_oauth_client_id");

-- CreateIndex
CREATE UNIQUE INDEX "mcp_oauth_code_code_hash_key" ON "mcp_oauth_code"("code_hash");

-- CreateIndex
CREATE INDEX "mcp_oauth_code_mcp_oauth_grant_id_idx" ON "mcp_oauth_code"("mcp_oauth_grant_id");

-- CreateIndex
CREATE UNIQUE INDEX "mcp_oauth_token_token_hash_key" ON "mcp_oauth_token"("token_hash");

-- CreateIndex
CREATE INDEX "mcp_oauth_token_mcp_oauth_grant_id_idx" ON "mcp_oauth_token"("mcp_oauth_grant_id");

-- CreateIndex
CREATE INDEX "mcp_oauth_token_family_id_idx" ON "mcp_oauth_token"("family_id");

-- CreateIndex
CREATE INDEX "mcp_oauth_token_expires_at_idx" ON "mcp_oauth_token"("expires_at");
