import { IconAlertTriangle, IconSearch } from "@tabler/icons-react";
import { useState } from "react";
import { Alert } from "react-bootstrap";
import { type ApiKey, revokeApiKey } from "src/api/backend";
import { Button, Loading } from "src/components";
import { useApiKeys, useUser } from "src/hooks";
import { API_KEYS_QUERY_KEY } from "src/hooks/useApiKeys";
import { formatDateTime, intl, T } from "src/locale";
import { showApiKeyModal, showDeleteConfirmModal } from "src/modals";
import { API_KEY_SECTION_LABELS, grantedSections, isExpired } from "src/modules/ApiKeys";
import { isAdmin } from "src/modules/Permissions";
import { relativeTime } from "src/modules/relativeTime";
import { showSuccess } from "src/notifications";
import styles from "./ApiKeys.module.css";

const t = (id: string, values?: Record<string, string | number>) => intl.formatMessage({ id }, values);

/** A search field only pays off once the list no longer fits at a glance */
const SEARCH_FROM = 6;

const formatDay = (unixSeconds: number) => intl.formatDate(unixSeconds * 1000, { dateStyle: "medium" });

const confirmRevoke = (key: ApiKey) =>
	showDeleteConfirmModal({
		title: <T id="api-keys.revoke.title" />,
		confirmLabel: <T id="api-keys.revoke" />,
		onConfirm: async () => {
			await revokeApiKey(key.id);
			showSuccess(t("api-keys.revoked", { name: key.name }));
		},
		invalidations: [API_KEYS_QUERY_KEY, ["audit-logs"]],
		children: <T id="api-keys.revoke.content" data={{ name: key.name }} />,
	});

interface RowProps {
	apiKey: ApiKey;
	showOwner: boolean;
}
function Row({ apiKey, showOwner }: RowProps) {
	const expired = isExpired(apiKey.expiresOn);
	const sections = grantedSections(apiKey.permissions);
	return (
		<tr>
			<td data-label={t("column.name")}>
				<div className="font-weight-medium text-break">{apiKey.name}</div>
				<div className={`text-secondary font-monospace mt-1 ${styles.prefix}`}>{apiKey.keyPrefix}…</div>
				{showOwner ? (
					<div className="text-secondary mt-1">
						<T id="api-keys.owner" data={{ name: apiKey.owner?.name || `#${apiKey.userId}` }} />
					</div>
				) : null}
				{apiKey.ownerActive === false ? (
					<span className="badge bg-red-lt mt-1">
						<IconAlertTriangle size={14} className="me-1" />
						<T id="api-keys.owner-inactive" />
					</span>
				) : null}
			</td>
			<td data-label={t("api-keys.permissions")}>
				<ul className={styles.rights}>
					{sections.length === 0 ? (
						<li>
							<T id="api-keys.no-rights" />
						</li>
					) : null}
					{sections.map((section) => (
						<li key={section}>
							<T id={API_KEY_SECTION_LABELS[section]} />
							{": "}
							<span className="text-secondary">
								<T id={`api-keys.level.${apiKey.permissions[section]}`} />
							</span>
						</li>
					))}
					<li className="text-secondary mt-1">
						<T id={`api-keys.visibility.${apiKey.permissions.visibility === "all" ? "all" : "user"}`} />
					</li>
				</ul>
			</td>
			<td data-label={t("api-keys.validity")}>
				{apiKey.expiresOn === null ? (
					<div>
						<T id="api-keys.expires.never" />
					</div>
				) : expired ? (
					<div>
						<span className="badge bg-red-lt">
							<IconAlertTriangle size={14} className="me-1" />
							<T id="api-keys.expired" />
						</span>
						<div className="text-secondary mt-1">
							<T id="api-keys.expired.since" data={{ date: formatDay(apiKey.expiresOn) }} />
						</div>
					</div>
				) : (
					<div>
						<T id="api-keys.expires.until" data={{ date: formatDay(apiKey.expiresOn) }} />
					</div>
				)}
				<div className="text-secondary mt-1 text-break">
					{apiKey.allowedIps.length ? (
						<T id="api-keys.ip-binding.only" data={{ ips: apiKey.allowedIps.join(", ") }} />
					) : (
						<T id="api-keys.ip-binding.none" />
					)}
				</div>
			</td>
			<td data-label={t("api-keys.last-used")}>
				{apiKey.lastUsedOn ? (
					<>
						<div title={formatDateTime(apiKey.lastUsedOn, intl.locale)}>{relativeTime(apiKey.lastUsedOn)}</div>
						{apiKey.lastUsedIp ? (
							<div className="text-secondary mt-1 text-break">
								<T id="api-keys.last-used.from" data={{ ip: apiKey.lastUsedIp }} />
							</div>
						) : null}
					</>
				) : (
					<span className="text-secondary">
						<T id="api-keys.last-used.never" />
					</span>
				)}
			</td>
			<td className="text-md-end">
				<Button size="sm" variant="outline" color="red" onClick={() => confirmRevoke(apiKey)}>
					<T id="api-keys.revoke" />
				</Button>
			</td>
		</tr>
	);
}

export default function ApiKeys() {
	const { data: me } = useUser("me");
	const { data, isLoading, isError, error } = useApiKeys();
	const [search, setSearch] = useState("");
	// Admins get the keys of every user: say whose each one is
	const showOwner = isAdmin(me?.roles);

	const needle = search.trim().toLowerCase();
	const keys = data ?? [];
	const filtered = needle
		? keys.filter((key) =>
				[key.name, key.keyPrefix, key.owner?.name ?? "", key.owner?.email ?? ""].some((value) =>
					value.toLowerCase().includes(needle),
				),
			)
		: keys;

	return (
		<>
			<div className="card-body">
				<div className="d-flex align-items-start justify-content-between gap-3 flex-wrap">
					<div className={styles.intro}>
						<h3 className="card-title mb-1">
							<T id="settings.api-keys" />
						</h3>
						<div className="text-secondary small">
							<T id={showOwner ? "api-keys.intro-admin" : "api-keys.intro"} />
						</div>
					</div>
					{keys.length ? (
						<Button actionType="primary" onClick={showApiKeyModal}>
							<T id="api-keys.add" />
						</Button>
					) : null}
				</div>
				{keys.length >= SEARCH_FROM ? (
					<div className={`input-group input-group-flat platform-search mt-3 ${styles.search}`}>
						<span className="input-group-text input-group-text-sm">
							<IconSearch size={16} />
						</span>
						<input
							type="search"
							className="form-control form-control-sm"
							autoComplete="off"
							aria-label={t("api-keys.search")}
							value={search}
							onChange={(e) => setSearch(e.target.value)}
						/>
					</div>
				) : null}
			</div>

			{isLoading ? (
				<div className="card-body pt-0">
					<Loading noLogo />
				</div>
			) : isError ? (
				<div className="card-body pt-0">
					<Alert variant="danger" className="mb-0">
						{error?.message || "Unknown error"}
					</Alert>
				</div>
			) : keys.length === 0 ? (
				<div className="card-body pt-0 text-center">
					<h3 className="mt-4">
						<T id="api-keys.empty" />
					</h3>
					<p className="text-secondary">
						<T id="api-keys.empty.hint" />
					</p>
					<Button actionType="primary" className="mb-4" onClick={showApiKeyModal}>
						<T id="api-keys.add" />
					</Button>
				</div>
			) : filtered.length === 0 ? (
				<div className="card-body pt-0 text-center">
					<h3 className="my-4">
						<T id="empty-search" />
					</h3>
				</div>
			) : (
				<div className="border-top">
					<table className={`table table-vcenter mb-0 ${styles.table}`}>
						<thead>
							<tr>
								<th>
									<T id="column.name" />
								</th>
								<th>
									<T id="api-keys.permissions" />
								</th>
								<th>
									<T id="api-keys.validity" />
								</th>
								<th>
									<T id="api-keys.last-used" />
								</th>
								<th>
									<span className="visually-hidden">
										<T id="api-keys.revoke" />
									</span>
								</th>
							</tr>
						</thead>
						<tbody>
							{filtered.map((key) => (
								<Row key={key.id} apiKey={key} showOwner={showOwner} />
							))}
						</tbody>
					</table>
				</div>
			)}
		</>
	);
}
