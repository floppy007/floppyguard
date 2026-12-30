#!/usr/bin/env node
// Security floor for installed dependencies.
//
// install.sh, update.sh and CI install strictly from the lockfiles (--frozen-lockfile). This check runs
// right after the install and refuses to continue when any installed copy of a package listed below is
// older than its patched version — so a stale lockfile, a manual `yarn add` or a cached node_modules can
// never bring a fixed vulnerability back unnoticed.
//
// Usage: node scripts/check-dependency-floor.mjs [backend|frontend|test ...]   (default: backend frontend)
// Raise a minimum here whenever a security update lands; never lower one.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const FLOOR = {
	backend: { liquidjs: "10.26.0", "basic-ftp": "6.2.4", lodash: "4.18.1", "express-fileupload": "1.6.0", mysql2: "3.25.0", minimatch: "11.0.25", semver: "7.8.6", "js-yaml": "4.3.3" },
	frontend: { "react-router": "7.18.5", "react-router-dom": "7.18.5", parse5: "8.1.1", ws: "8.23.2" },
	test: {
		lodash: "4.18.1",
		axios: "1.22.0",
		"brace-expansion": "5.0.12",
		"cross-spawn": "7.1.0",
		"follow-redirects": "1.16.2",
		glob: "15.0.5",
		"js-yaml": "4.3.3",
		minimatch: "11.0.25",
		semver: "7.8.6",
		"serialize-javascript": "7.1.3",
		systeminformation: "5.33.16",
		tar: "8.2.1",
		ws: "7.5.15",
	},
};

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const parts = (v) => String(v).split(/[.+-]/).slice(0, 3).map((n) => Number.parseInt(n, 10) || 0);
const older = (a, b) => {
	const [x, y] = [parts(a), parts(b)];
	for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i];
	return false;
};

// Every installed copy counts, nested ones included (a transitive old copy is just as exploitable).
const findCopies = (nodeModules, names, found = []) => {
	let entries;
	try {
		entries = fs.readdirSync(nodeModules, { withFileTypes: true });
	} catch {
		return found;
	}
	for (const e of entries) {
		if (!e.isDirectory() || e.name.startsWith(".")) continue;
		const dirs = e.name.startsWith("@")
			? fs.readdirSync(path.join(nodeModules, e.name), { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => `${e.name}/${d.name}`)
			: [e.name];
		for (const name of dirs) {
			const dir = path.join(nodeModules, name);
			if (names.includes(name)) {
				try {
					found.push({ name, dir, version: JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8")).version });
				} catch {
					/* not a package */
				}
			}
			findCopies(path.join(dir, "node_modules"), names, found);
		}
	}
	return found;
};

const targets = process.argv.slice(2).length ? process.argv.slice(2) : ["backend", "frontend"];
let failed = false;
for (const target of targets) {
	const floor = FLOOR[target];
	if (!floor) {
		console.error(`dependency floor: unknown target "${target}"`);
		process.exit(2);
	}
	const nm = path.join(root, target, "node_modules");
	if (!fs.existsSync(nm)) {
		console.error(`dependency floor: ${target}/node_modules missing – install dependencies first`);
		process.exit(2);
	}
	const copies = findCopies(nm, Object.keys(floor));
	for (const [name, min] of Object.entries(floor)) {
		const mine = copies.filter((c) => c.name === name);
		const bad = mine.filter((c) => older(c.version, min));
		for (const c of bad) {
			failed = true;
			console.error(`dependency floor: ${path.relative(root, c.dir)} is ${c.version}, needs >= ${min} (security fix)`);
		}
		if (!bad.length && mine.length) console.log(`dependency floor: ${target} ${name} ${[...new Set(mine.map((c) => c.version))].join(", ")} >= ${min} ok`);
	}
}
process.exit(failed ? 1 : 0);
