import Alert from "react-bootstrap/Alert";
import { LoadingPage } from "src/components";
import { useUser } from "src/hooks";
import { isAdmin } from "src/modules/Permissions";
import Layout from "./Layout";

/** Open to every user: admins get all tabs, everyone else only their API keys. */
const Settings = () => {
	const { data: me, isLoading, error } = useUser("me");

	if (isLoading) {
		return <LoadingPage noLogo />;
	}
	if (!me) {
		return <Alert variant="danger">{error?.message || "Unknown error"}</Alert>;
	}
	return <Layout isAdmin={isAdmin(me.roles)} />;
};

export default Settings;
