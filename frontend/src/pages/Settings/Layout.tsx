import { type ComponentType, useState } from "react";
import { T } from "src/locale";
import ApiKeys from "./ApiKeys";
import ApplicationUpdate from "./ApplicationUpdate";
import Cloudflare from "./Cloudflare";
import DefaultSite from "./DefaultSite";
import GeoFilter from "./GeoFilter";
import Notifications from "./Notifications";
import SsoSettings from "./SsoSettings";

interface Tab {
	id: string;
	component: ComponentType;
	/** Reads and writes admin-only settings: never rendered for other users */
	adminOnly: boolean;
}

// The first tab a user may see is the default
const TABS: Tab[] = [
	{ id: "default-site", component: DefaultSite, adminOnly: true },
	{ id: "sso", component: SsoSettings, adminOnly: true },
	{ id: "geo-filter", component: GeoFilter, adminOnly: true },
	{ id: "cloudflare", component: Cloudflare, adminOnly: true },
	{ id: "notifications", component: Notifications, adminOnly: true },
	{ id: "api-keys", component: ApiKeys, adminOnly: false },
	{ id: "application-update", component: ApplicationUpdate, adminOnly: true },
];

interface Props {
	isAdmin: boolean;
}
export default function Layout({ isAdmin }: Props) {
	// Taken from https://preview.tabler.io/settings.html
	// Refer to that when updating this content
	const tabs = TABS.filter((tab) => isAdmin || !tab.adminOnly);
	// The hash only selects among the tabs this user may see (e.g. #sso as a non-admin)
	const [activeId, setActiveId] = useState(() => window.location.hash.replace("#", ""));
	const active = tabs.find((tab) => tab.id === activeId) ?? tabs[0];
	const ActiveComponent = active.component;

	return (
		<div className="card platform-admin-card">
			<div className="card-status-top bg-teal" />
			<div className="card-table">
				<div className="card-header">
					<div className="platform-admin-header">
						<h2 className="platform-admin-title">
							<T id="settings" />
						</h2>
					</div>
				</div>
				<div className="row g-0">
					<div className="col-12 col-md-3 border-end platform-settings-nav">
						<div className="card-body mt-0 pt-0">
							<div className="list-group list-group-transparent">
								{tabs.map((tab) => (
									<a
										key={tab.id}
										href={`#${tab.id}`}
										className={`list-group-item list-group-item-action d-flex align-items-center ${tab.id === active.id ? "active" : ""}`}
										aria-current={tab.id === active.id ? "page" : undefined}
										onClick={(e) => {
											e.preventDefault();
											setActiveId(tab.id);
										}}
									>
										<T id={`settings.${tab.id}`} />
									</a>
								))}
							</div>
						</div>
					</div>
					<div className="col-12 col-md-9 d-flex flex-column">
						<ActiveComponent />
					</div>
				</div>
			</div>
		</div>
	);
}
