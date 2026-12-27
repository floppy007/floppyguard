// Objection Docs:
// http://vincit.github.io/objection.js/

import { Model } from "objection";
import db from "../db.js";
import User from "./user.js";

Model.knex(db());

class ApiKey extends Model {
	$beforeInsert() {
		this.created_on = Math.floor(Date.now() / 1000);
	}

	static get name() {
		return "ApiKey";
	}

	static get tableName() {
		return "api_key";
	}

	static get jsonAttributes() {
		return ["permissions", "allowed_ips"];
	}

	static get relationMappings() {
		return {
			owner: {
				relation: Model.HasOneRelation,
				modelClass: User,
				join: { from: "api_key.user_id", to: "user.id" },
			},
		};
	}
}

export default ApiKey;
