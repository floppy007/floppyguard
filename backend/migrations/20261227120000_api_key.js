import { migrate as logger } from "../logger.js";

const migrateName = "api_key";

// Personal API keys: a restricted bearer credential of one user. Only the
// SHA-256 of the key is stored, the key itself is shown once at creation.
// permissions/allowed_ips are JSON, all dates are unix seconds.
const up = async (knex) => {
	logger.info(`[${migrateName}] Migrating Up...`);
	if (!(await knex.schema.hasTable("api_key"))) {
		await knex.schema.createTable("api_key", (table) => {
			table.increments().primary();
			table.integer("created_on").unsigned().notNullable();
			table.integer("user_id").unsigned().notNullable().index();
			table.string("name", 100).notNullable();
			table.string("key_prefix", 16).notNullable();
			table.string("key_hash", 64).notNullable().unique();
			table.text("permissions").notNullable();
			table.text("allowed_ips").notNullable();
			table.integer("expires_on").unsigned().nullable();
			table.integer("last_used_on").unsigned().nullable();
			table.string("last_used_ip", 45).nullable();
			table.integer("revoked_on").unsigned().nullable();
		});
	}
	logger.info(`[${migrateName}] api_key ensured`);
};

const down = async (knex) => {
	logger.info(`[${migrateName}] Migrating Down...`);
	await knex.schema.dropTableIfExists("api_key");
	logger.info(`[${migrateName}] dropped`);
};

export { down, up };
