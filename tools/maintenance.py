"""Catalogue and coverage generators."""

from __future__ import annotations


# Running a script from tools/ needs the repository root importable.
import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))

import json
from pathlib import Path
import sys
from zerospecter.analysis.analysis import RULES
from zerospecter.catalog import CHECK_INFO, MODULE_ORDER, MODULE_SPECS
from zerospecter.checks import list_check_metadata


# -------------------------------------------------------------------------
# from generate_probes.py
# -------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "zerospecter" / "data" / "probes.json"

# (product, category, severity, cwe, signature, impact, remediation, paths)
# `signature` is a regex matched against the response body; a path that returns
# 200 without it is not reported.
PRODUCTS: list[tuple[str, str, str, str, str, str, str, list[str]]] = [
    (
        "WordPress", "cms", "medium", "CWE-200", r"wp-content|wp-includes|wp-login|WordPress",
        "A WordPress installation is reachable; the exact version and plugin set drive the attack surface.",
        "Keep core, themes and plugins patched; remove readme and version files.",
        ["wp-login.php", "wp-admin/", "wp-json/", "wp-json/wp/v2/users", "xmlrpc.php", "readme.html",
         "license.txt", "wp-content/", "wp-content/plugins/", "wp-content/themes/", "wp-content/uploads/",
         "wp-content/debug.log", "wp-config.php.bak", "wp-cron.php", "wp-signup.php", "wp-trackback.php"],
    ),
    (
        "Joomla", "cms", "medium", "CWE-200", r"Joomla|/media/system/js/|joomla",
        "Joomla installation reachable.",
        "Keep Joomla and extensions updated; restrict /administrator/.",
        ["administrator/", "administrator/index.php", "components/", "modules/", "plugins/", "templates/",
         "media/system/js/", "configuration.php~", "htaccess.txt", "web.config.txt", "README.txt",
         "administrator/manifests/files/joomla.xml"],
    ),
    (
        "Drupal", "cms", "medium", "CWE-200", r"Drupal|sites/default/files|drupal",
        "Drupal installation reachable.",
        "Keep core and contrib modules patched; remove CHANGELOG and update.php exposure.",
        ["CHANGELOG.txt", "core/CHANGELOG.txt", "sites/default/", "sites/default/files/",
         "sites/default/settings.php", "user/login", "user/register", "admin/", "update.php",
         "core/install.php", "robots.txt", "web.config", ".htaccess"],
    ),
    (
        "Magento", "cms", "medium", "CWE-200", r"Magento|mage/|frontend",
        "Magento storefront reachable.",
        "Restrict /admin, disable developer mode and protect /downloader.",
        ["admin", "downloader/", "index.php/admin", "js/mage/", "skin/frontend/", "media/", "var/",
         "app/etc/local.xml", "app/etc/env.php", "errors/", "install.php", "RELEASE_NOTES.txt"],
    ),
    (
        "PrestaShop", "cms", "low", "CWE-200", r"PrestaShop|prestashop",
        "PrestaShop storefront reachable.", "Remove the install directory and admin finder.",
        ["admin/", "install/", "modules/", "themes/", "config/settings.inc.php", "docs/", "webservice/",
         "img/", "upload/"],
    ),
    (
        "OpenCart", "cms", "low", "CWE-200", r"OpenCart|opencart",
        "OpenCart storefront reachable.", "Remove install/ and restrict admin/.",
        ["admin/", "install/", "catalog/", "system/", "config.php", "config-dist.php", "image/",
         "download/", "index.php?route=common/home"],
    ),
    (
        "Moodle", "lms", "medium", "CWE-200", r"Moodle|moodle",
        "Moodle learning platform reachable.", "Keep Moodle patched and disable guest browsing.",
        ["login/index.php", "admin/", "user/profile.php", "course/", "mod/", "lib/", "config.php",
         "phpinfo.php", "install.php", "webservice/", "theme/"],
    ),
    (
        "Ghost", "cms", "low", "CWE-200", r"Ghost|ghost-url",
        "Ghost blog reachable.", "Restrict /ghost and keep the version current.",
        ["ghost/", "ghost/signin/", "ghost/api/v2/", "assets/", "content/", "content/images/",
         "rss/", "sitemap.xml"],
    ),
    (
        "TYPO3", "cms", "low", "CWE-200", r"TYPO3|typo3",
        "TYPO3 installation reachable.", "Restrict /typo3 and remove install tool.",
        ["typo3/", "typo3/login", "typo3/install/", "typo3conf/", "typo3temp/", "fileadmin/",
         "uploads/", "index.php?id=1"],
    ),
    (
        "1C-Bitrix", "cms", "low", "CWE-200", r"bitrix",
        "Bitrix site reachable.", "Restrict /bitrix/admin and remove restore.php.",
        ["bitrix/", "bitrix/admin/", "bitrix/php_interface/", "bitrix/backup/", "restore.php",
         "upload/", "desktop_app/"],
    ),
    (
        "vBulletin", "forum", "low", "CWE-200", r"vBulletin|vbulletin",
        "vBulletin forum reachable.", "Keep the forum patched; remove install/.",
        ["admincp/", "modcp/", "install/", "includes/config.php", "core/", "ajax.php", "memberlist.php"],
    ),
    (
        "phpBB", "forum", "low", "CWE-200", r"phpBB|phpbb",
        "phpBB forum reachable.", "Keep phpBB patched and remove install/.",
        ["adm/", "install/", "config.php", "includes/", "styles/", "ucp.php", "viewtopic.php", "cache/"],
    ),
    (
        "Discourse", "forum", "low", "CWE-200", r"discourse",
        "Discourse forum reachable.", "Restrict admin routes and keep it updated.",
        ["admin/", "latest.json", "site.json", "users/", "u/admin/summary", "about.json", "logs/"],
    ),
    (
        "Jenkins", "ci", "high", "CWE-200", r"Jenkins",
        "Jenkins controller reachable; the script console executes Groovy.",
        "Require authentication, disable the CLI and keep Jenkins patched.",
        ["script", "manage", "asynchPeople/", "securityRealm/", "computer/", "api/json", "cli/",
         "jnlpJars/jenkins-cli.jar", "view/all/", "whoAmI/api/json", "pluginManager/api/json", "user/"],
    ),
    (
        "Grafana", "monitoring", "medium", "CWE-200", r"Grafana|grafana",
        "Grafana reachable; anonymous access exposes dashboards and data sources.",
        "Disable anonymous access, rotate the admin password and restrict the network.",
        ["login", "api/health", "api/datasources", "api/org", "public/", "dashboards", "api/user",
         "api/admin/settings", "api/search"],
    ),
    (
        "Kibana", "monitoring", "medium", "CWE-200", r"Kibana|kbn-",
        "Kibana reachable; the index pattern exposes Elasticsearch data.",
        "Require authentication and restrict Kibana to trusted networks.",
        ["app/kibana", "api/status", "app/monitoring", "api/saved_objects/_find", "login",
         "bundles/", "app/home", "api/features"],
    ),
    (
        "Prometheus", "monitoring", "medium", "CWE-200", r"Prometheus",
        "Prometheus UI reachable; every target and metric label is enumerable.",
        "Restrict Prometheus to the monitoring network.",
        ["graph", "targets", "api/v1/targets", "api/v1/query?query=up", "config", "status",
         "api/v1/status/config", "alerts", "rules"],
    ),
    (
        "Alertmanager", "monitoring", "medium", "CWE-200", r"Alertmanager",
        "Alertmanager reachable; alert receivers and silences are exposed.",
        "Restrict Alertmanager to the monitoring network.",
        ["", "#/alerts", "#/silences", "api/v2/status", "api/v2/alerts"],
    ),
    (
        "Zabbix", "monitoring", "medium", "CWE-200", r"Zabbix|zabbix",
        "Zabbix frontend reachable.", "Restrict the frontend and enforce strong admin credentials.",
        ["index.php", "zabbix.php", "api_jsonrpc.php", "chart2.php", "dashboard.php", "setup.php",
         "conf/", "js/"],
    ),
    (
        "Nagios", "monitoring", "medium", "CWE-200", r"Nagios|nagios",
        "Nagios web interface reachable.", "Require authentication and restrict by IP.",
        ["nagios/", "nagios/cgi-bin/status.cgi", "nagios/cgi-bin/config.cgi", "nagios/side.php",
         "nagios/index.php", "cgi-bin/status.cgi"],
    ),
    (
        "Cacti", "monitoring", "medium", "CWE-200", r"Cacti|cacti",
        "Cacti reachable.", "Keep Cacti patched; it has a history of SQL injection and RCE.",
        ["index.php", "cacti/", "graph_view.php", "settings.php", "user_admin.php", "include/",
         "install/"],
    ),
    (
        "Munin", "monitoring", "low", "CWE-200", r"Munin|munin",
        "Munin statistics reachable.", "Restrict Munin to trusted networks.",
        ["munin/", "munin/index.html", "munin/static/", "cgi-bin/munin-cgi-graph"],
    ),
    (
        "Netdata", "monitoring", "medium", "CWE-200", r"Netdata|netdata",
        "Netdata dashboard reachable; live system metrics are public.",
        "Bind Netdata to localhost or require authentication.",
        ["", "api/v1/info", "api/v1/charts", "api/v1/allmetrics?format=json", "dashboard.js"],
    ),
    (
        "phpSysInfo", "monitoring", "medium", "CWE-200", r"phpSysInfo|phpsysinfo",
        "phpSysInfo exposes host, kernel, memory and network details.",
        "Remove phpSysInfo from production.",
        ["", "index.php", "xml.php?plugin=static", "includes/", "plugins/"],
    ),
    (
        "Webmin", "admin", "high", "CWE-200", r"Webmin|webmin",
        "Webmin administrative interface reachable.",
        "Restrict Webmin to localhost and keep it patched.",
        [":10000/", "webmin/", "webmin/login.cgi", "session_login.cgi", "unauthenticated/"],
    ),
    (
        "cPanel", "admin", "medium", "CWE-200", r"cPanel|cpanel",
        "cPanel hosting panel reachable.", "Restrict the panel by IP and enable two-factor.",
        [":2082/", ":2083/", "cpanel", ":2086/", ":2087/", "webmail", ":2095/", ":2096/"],
    ),
    (
        "Plesk", "admin", "medium", "CWE-200", r"Plesk|plesk",
        "Plesk control panel reachable.", "Restrict the panel by IP and enable two-factor.",
        [":8443/", "plesk/", "login_up.php", ":8880/"],
    ),
    (
        "DirectAdmin", "admin", "medium", "CWE-200", r"DirectAdmin|directadmin",
        "DirectAdmin panel reachable.", "Restrict by IP and keep it patched.",
        [":2222/", "CMD_LOGIN", "CMD_API_SHOW_USERS"],
    ),
    (
        "Cockpit", "admin", "medium", "CWE-200", r"Cockpit|cockpit",
        "Cockpit host management reachable.", "Restrict Cockpit to localhost.",
        [":9090/", "cockpit/", "cockpit/login", "cockpit/@localhost/system/terminal.html"],
    ),
    (
        "RabbitMQ management", "messaging", "high", "CWE-200", r"RabbitMQ|rabbitmq",
        "RabbitMQ management UI reachable; default guest/guest grants administrator access.",
        "Delete the guest account and restrict port 15672.",
        [":15672/", ":15672/api/overview", ":15672/api/queues", ":15672/api/nodes", ":15672/#/queues"],
    ),
    (
        "Apache Solr", "search", "high", "CWE-200", r"Solr|solr",
        "Solr admin UI reachable; core configuration and query handlers are exposed.",
        "Enable Solr authentication and restrict the admin UI.",
        ["solr/", "solr/#/", "solr/admin/cores?action=STATUS", "solr/admin/info/system",
         "solr/admin/metrics", "solr/admin/collections?action=CLUSTERSTATUS"],
    ),
    (
        "Sonatype Nexus", "repository", "medium", "CWE-200", r"Nexus|nexus",
        "Nexus repository manager reachable.", "Require authentication and restrict the UI.",
        ["", "service/rest/v1/status", "service/rest/v1/repositories", "service/rest/v1/components",
         "#admin/repository", "repository/"],
    ),
    (
        "JFrog Artifactory", "repository", "medium", "CWE-200", r"Artifactory|artifactory",
        "Artifactory reachable; repository listings expose artefacts.",
        "Require authentication and restrict anonymous access.",
        ["artifactory/", "artifactory/api/system/ping", "artifactory/api/repositories",
         "artifactory/webapp/", "artifactory/api/storage"],
    ),
    (
        "SonarQube", "ci", "medium", "CWE-200", r"SonarQube|sonarqube",
        "SonarQube reachable; project metrics and source may be public.",
        "Require authentication and force authentication for projects.",
        ["", "api/system/status", "api/projects/search", "api/components/search", "about", "projects"],
    ),
    (
        "GitLab", "devtools", "medium", "CWE-200", r"GitLab|gitlab",
        "GitLab reachable; public projects and the API are exposed.",
        "Disable public sign-up, restrict registration and keep GitLab patched.",
        ["users/sign_in", "explore", "api/v4/projects", "api/v4/users", "-/health",
         "help", "admin", "users/sign_up"],
    ),
    (
        "Gitea", "devtools", "low", "CWE-200", r"Gitea|gitea",
        "Gitea reachable.", "Disable open registration and restrict the admin routes.",
        ["", "explore/repos", "api/v1/version", "user/sign_up", "admin", "-/metrics"],
    ),
    (
        "Bitbucket", "devtools", "low", "CWE-200", r"Bitbucket|bitbucket",
        "Bitbucket server reachable.", "Restrict public repositories.",
        ["", "projects", "rest/api/1.0/projects", "login", "dashboard"],
    ),
    (
        "Jira", "devtools", "low", "CWE-200", r"Jira|jira",
        "Jira reachable; issue metadata and user directory may be public.",
        "Restrict anonymous access and keep Jira patched.",
        ["", "secure/Dashboard.jspa", "rest/api/2/serverInfo", "rest/api/2/user/search?username=a",
         "login.jsp", "issues/", "browse/"],
    ),
    (
        "Confluence", "devtools", "low", "CWE-200", r"Confluence|confluence",
        "Confluence reachable; spaces and pages may be public.",
        "Restrict anonymous access and keep Confluence patched.",
        ["", "dashboard.action", "rest/api/space", "login.action", "display/", "spaces/list"],
    ),
    (
        "TeamCity", "ci", "medium", "CWE-200", r"TeamCity|teamcity",
        "TeamCity reachable; build configuration and artefacts may be public.",
        "Require authentication and restrict the server.",
        ["", "login.html", "app/rest/server", "app/rest/projects", "guestAuth/app/rest/projects"],
    ),
    (
        "Bamboo", "ci", "low", "CWE-200", r"Bamboo|bamboo",
        "Bamboo reachable.", "Require authentication and restrict the server.",
        ["", "browse/", "rest/api/latest/plan", "user/login!default.action"],
    ),
    (
        "Drone CI", "ci", "low", "CWE-200", r"Drone|drone",
        "Drone CI reachable.", "Restrict the server and require authentication.",
        ["", "api/user", "api/user/repos", "login"],
    ),
    (
        "Argo CD", "ci", "high", "CWE-200", r"Argo CD|argocd",
        "Argo CD reachable; applications and cluster credentials may be exposed.",
        "Require SSO and restrict the UI.",
        ["", "api/v1/applications", "api/v1/session/userinfo", "api/v1/clusters", "login"],
    ),
    (
        "Portainer", "containers", "high", "CWE-200", r"Portainer|portainer",
        "Portainer reachable; container control is one step from host access.",
        "Require authentication and restrict the UI.",
        [":9000/", ":9443/", "api/system/status", "api/users/admin/check", "#/auth"],
    ),
    (
        "Rancher", "containers", "high", "CWE-200", r"Rancher|rancher",
        "Rancher reachable; cluster management is exposed.",
        "Require SSO and restrict the UI.",
        ["", "v3-public/localProviders", "v3/users?me=true", "login", "dashboard/"],
    ),
    (
        "MinIO", "storage", "high", "CWE-200", r"MinIO|minio",
        "MinIO console reachable; buckets may be listable.",
        "Require authentication and restrict the console port.",
        [":9000/", ":9001/", "minio/health/live", "minio/admin/v3/info", "login"],
    ),
    (
        "CouchDB", "database", "high", "CWE-200", r"couchdb|CouchDB",
        "CouchDB reachable; the admin party exposes every database.",
        "Set an admin password and bind to localhost.",
        [":5984/", "_all_dbs", "_utils/", "_membership", "_node/_local/_config", "_session"],
    ),
    (
        "HashiCorp Consul", "infrastructure", "high", "CWE-200", r"Consul|consul",
        "Consul reachable; service catalogue and KV store are exposed.",
        "Enable ACLs and restrict the HTTP API.",
        [":8500/", "v1/catalog/services", "v1/agent/self", "v1/kv/?recurse", "ui/", "v1/status/leader"],
    ),
    (
        "HashiCorp Vault", "secrets", "high", "CWE-200", r"Vault|vault",
        "Vault reachable; sealing state and auth methods are visible.",
        "Restrict the API and enforce TLS.",
        [":8200/", "v1/sys/health", "v1/sys/seal-status", "ui/", "v1/sys/mounts"],
    ),
    (
        "HashiCorp Nomad", "infrastructure", "medium", "CWE-200", r"Nomad|nomad",
        "Nomad reachable; jobs and allocations are exposed.",
        "Enable ACLs and restrict the API.",
        [":4646/", "v1/jobs", "v1/nodes", "v1/agent/self", "ui/"],
    ),
    (
        "Traefik dashboard", "proxy", "medium", "CWE-200", r"Traefik|traefik",
        "Traefik dashboard reachable; routers and services are enumerable.",
        "Disable the dashboard or protect it with authentication.",
        [":8080/dashboard/", ":8080/api/rawdata", "dashboard/", "api/rawdata", "api/http/routers"],
    ),
    (
        "Docker Registry", "containers", "high", "CWE-200", r"repositories|docker-distribution",
        "Registry API reachable; every image and tag can be listed and pulled.",
        "Require authentication on the registry.",
        [":5000/v2/", ":5000/v2/_catalog", ":5000/v2/_catalog?n=100", "v2/_catalog"],
    ),
    (
        "Harbor", "containers", "medium", "CWE-200", r"Harbor|harbor",
        "Harbor registry reachable.", "Require authentication and restrict public projects.",
        ["", "api/v2.0/projects", "api/v2.0/systeminfo", "api/v2.0/users/current", "harbor/projects"],
    ),
    (
        "Kubernetes API", "containers", "high", "CWE-200", r"kubernetes|Kubernetes",
        "Kubernetes API reachable; anonymous discovery may be enabled.",
        "Disable anonymous auth and restrict the API server.",
        [":6443/version", ":6443/api", ":6443/apis", ":6443/healthz", ":8443/api/v1/namespaces"],
    ),
    (
        "Kubernetes Dashboard", "containers", "high", "CWE-200", r"Kubernetes Dashboard|kubernetes-dashboard",
        "Kubernetes dashboard reachable.", "Require authentication and restrict access.",
        ["api/v1/namespaces/kubernetes-dashboard/services/https:kubernetes-dashboard:/proxy/",
         "#/login", "api/v1/namespaces/kube-system/services/https:kubernetes-dashboard:/proxy/"],
    ),
    (
        "phpMyAdmin", "database", "medium", "CWE-200", r"phpMyAdmin|pma_",
        "phpMyAdmin reachable; database administration is one password away.",
        "Restrict phpMyAdmin by IP, require TLS and remove the setup directory.",
        ["phpmyadmin/", "phpMyAdmin/", "pma/", "phpmyadmin/index.php", "phpmyadmin/setup/",
         "phpmyadmin/README", "phpmyadmin/ChangeLog", "phpmyadmin/doc/html/index.html"],
    ),
    (
        "Adminer", "database", "medium", "CWE-200", r"Adminer|adminer",
        "Adminer reachable; a single PHP file with full database access.",
        "Remove Adminer from production or restrict it by IP.",
        ["adminer.php", "adminer/", "adminer/index.php", "adminer-4.8.1.php", "editor.php"],
    ),
    (
        "pgAdmin", "database", "medium", "CWE-200", r"pgAdmin|pgadmin",
        "pgAdmin reachable.", "Require authentication and restrict the port.",
        [":5050/", "pgadmin/", "browser/", "login"],
    ),
    (
        "mongo-express", "database", "high", "CWE-200", r"mongo-express|Mongo Express",
        "mongo-express reachable; databases are browsable.",
        "Enable authentication and restrict the port.",
        [":8081/", "db/", "db/admin/", "checkConnection"],
    ),
    (
        "Redis Commander", "database", "high", "CWE-200", r"Redis Commander|redis-commander",
        "Redis Commander reachable; keys are browsable.",
        "Enable authentication and restrict the port.",
        [":8081/", ":8082/", "apiv1/databases", "apiv1/keys"],
    ),
    (
        "ClickHouse", "database", "high", "CWE-200", r"ClickHouse|clickhouse",
        "ClickHouse HTTP interface reachable; queries run without authentication by default.",
        "Enable authentication and restrict port 8123.",
        [":8123/?query=SELECT%201", ":8123/ping", "play", "query?query=SELECT%20version()"],
    ),
    (
        "InfluxDB", "database", "high", "CWE-200", r"InfluxDB|influxdb",
        "InfluxDB reachable; databases and measurements are enumerable.",
        "Enable authentication and restrict port 8086.",
        [":8086/ping", ":8086/query?q=SHOW+DATABASES", ":8086/health", ":8086/debug/vars"],
    ),
    (
        "Neo4j", "database", "medium", "CWE-200", r"Neo4j|neo4j",
        "Neo4j browser reachable.", "Require authentication and restrict port 7474.",
        [":7474/", ":7474/browser/", "db/data/", "db/manage/server/jmx/domain/org.neo4j"],
    ),
    (
        "ArangoDB", "database", "high", "CWE-200", r"ArangoDB|arango",
        "ArangoDB reachable; databases may be readable without authentication.",
        "Enable authentication and restrict port 8529.",
        [":8529/", ":8529/_api/version", ":8529/_api/database", "_db/_system/_api/collection"],
    ),
    (
        "Elasticsearch", "database", "critical", "CWE-200", r"cluster_name|You Know, for Search",
        "Elasticsearch reachable without authentication; every index is readable.",
        "Enable the security module and bind to a private interface.",
        [":9200/", ":9200/_cat/indices", ":9200/_cluster/health", ":9200/_nodes", ":9200/_all/_search",
         ":9200/_cat/nodes", ":9200/_mapping", ":9200/_stats"],
    ),
    (
        "OpenSearch", "database", "high", "CWE-200", r"OpenSearch|opensearch",
        "OpenSearch reachable; indices are enumerable.",
        "Enable the security plugin and restrict the port.",
        [":9200/", ":9200/_cat/indices", ":9200/_plugins/_security/health", ":9200/_cluster/health"],
    ),
    (
        "Logstash", "monitoring", "medium", "CWE-200", r"logstash|Logstash",
        "Logstash monitoring API reachable.", "Restrict the monitoring API.",
        [":9600/", ":9600/_node/stats", ":9600/_node/pipelines"],
    ),
    (
        "Apache HTTP Server", "web-server", "low", "CWE-200", r"Apache",
        "Apache is the web server.", "Hide the version banner and disable server-status/server-info.",
        ["server-status", "server-info", "icons/", "manual/", "cgi-bin/", "error/", "index.html",
         "apache2-default/", ".htaccess", ".htpasswd"],
    ),
    (
        "Nginx", "web-server", "low", "CWE-200", r"nginx|Nginx",
        "Nginx is the web server.", "Hide the version and disable stub_status.",
        ["nginx_status", "stub_status", "index.html", "50x.html", "nginx.conf"],
    ),
    (
        "Microsoft IIS", "web-server", "low", "CWE-200", r"IIS|iisstart",
        "Microsoft IIS is the web server.", "Remove the default page and disable WebDAV.",
        ["iisstart.htm", "iisstart.png", "web.config", "trace.axd", "elmah.axd", "_vti_bin/",
         "aspnet_client/", "webdav/"],
    ),
    (
        "Tomcat", "app-server", "medium", "CWE-200", r"Tomcat|Apache-Coyote",
        "Tomcat is reachable; the manager application grants WAR deployment.",
        "Remove the manager and host-manager apps, or restrict them by IP.",
        ["manager/html", "manager/status", "host-manager/html", "examples/", "docs/", "RELEASE-NOTES.txt",
         "webapps/", "docs/changelog.html"],
    ),
    (
        "Oracle WebLogic", "app-server", "high", "CWE-200", r"WebLogic|weblogic",
        "WebLogic console reachable; the console deploys applications.",
        "Restrict the console and apply CPU patches.",
        ["console/", "console/login/LoginForm.jsp", "uddiexplorer/", "bea_wls_internal/", "wls-wsat/"],
    ),
    (
        "IBM WebSphere", "app-server", "medium", "CWE-200", r"WebSphere|websphere",
        "WebSphere admin console reachable.", "Restrict the console by IP.",
        ["ibm/console", "ibm/console/login.do", "admin/", "was/"],
    ),
    (
        "JBoss / WildFly", "app-server", "high", "CWE-200", r"JBoss|WildFly|jboss",
        "JBoss management reachable.", "Remove the management console from untrusted networks.",
        ["jmx-console/", "web-console/", "admin-console/", "management/", "status", "jmx-console/HtmlAdaptor"],
    ),
    (
        "ColdFusion", "app-server", "high", "CWE-200", r"ColdFusion|coldfusion",
        "ColdFusion administrator reachable.", "Restrict /CFIDE and patch.",
        ["CFIDE/administrator/", "CFIDE/", "CFIDE/scripts/", "CFIDE/main/ide.cfm"],
    ),
    (
        "Spring Boot Actuator", "framework", "high", "CWE-200", r"actuator|Whitelabel|propertySources",
        "Spring Boot actuator endpoints are exposed; env and heapdump leak secrets.",
        "Disable actuator in production or require authentication on a management port.",
        ["actuator", "actuator/env", "actuator/health", "actuator/info", "actuator/mappings",
         "actuator/beans", "actuator/configprops", "actuator/heapdump", "actuator/threaddump",
         "actuator/loggers", "actuator/httptrace", "actuator/sessions", "actuator/caches",
         "actuator/scheduledtasks", "actuator/startup", "actuator/jolokia", "actuator/metrics",
         "actuator/prometheus", "env", "heapdump", "jolokia/", "trace"],
    ),
    (
        "Laravel", "framework", "medium", "CWE-200", r"Laravel|Ignition|laravel",
        "Laravel application detected; debug mode and Ignition enable code execution.",
        "Set APP_DEBUG=false, remove Ignition and restrict Telescope.",
        ["telescope", "telescope/requests", "_ignition/health-check", "_ignition/execute-solution",
         "storage/logs/laravel.log", "vendor/", "artisan", ".env", "server.php"],
    ),
    (
        "Django", "framework", "medium", "CWE-200", r"Django|csrfmiddlewaretoken",
        "Django application detected.", "Set DEBUG=False and restrict the admin path.",
        ["admin/", "admin/login/", "static/admin/css/base.css", "__debug__/", "api/", "accounts/login/"],
    ),
    (
        "Flask / Werkzeug", "framework", "medium", "CWE-200", r"Werkzeug|werkzeug",
        "Werkzeug development server detected; the debugger console executes Python.",
        "Never run the development server in production; set debug=False.",
        ["console", "__debugger__/", "static/", "favicon.ico"],
    ),
    (
        "Ruby on Rails", "framework", "medium", "CWE-200", r"Ruby on Rails|rails",
        "Rails application detected.", "Disable detailed exceptions and the routes inspector.",
        ["rails/info/routes", "rails/info/properties", "assets/", "404", "500", "users/sign_in"],
    ),
    (
        "Symfony", "framework", "medium", "CWE-200", r"Symfony|_profiler",
        "Symfony application detected; the profiler exposes requests and config.",
        "Disable the profiler in production.",
        ["_profiler/", "_profiler/latest", "app_dev.php", "app.php", "config.php", "web/config.php"],
    ),
    (
        "Next.js", "framework", "low", "CWE-200", r"_next|Next\.js|__NEXT_DATA__",
        "Next.js application detected.", "Remove source maps and disable the dev overlay in production.",
        ["_next/static/", "_next/static/chunks/", "api/", "_next/static/development/_buildManifest.js"],
    ),
    (
        "Nuxt", "framework", "low", "CWE-200", r"__NUXT__|_nuxt",
        "Nuxt application detected.", "Serve only compiled assets.",
        ["_nuxt/", "_nuxt/manifest.json", "_nuxt/static/", "api/"],
    ),
    (
        "Angular", "framework", "info", "CWE-200", r"ng-version|angular",
        "Angular application detected.", "Keep the framework patched.",
        ["main.js", "polyfills.js", "runtime.js", "assets/config.json", "assets/environments/"],
    ),
    (
        "React", "framework", "info", "CWE-200", r"react|data-reactroot",
        "React application detected.", "Remove source maps from production builds.",
        ["static/js/main.js", "static/js/main.js.map", "asset-manifest.json", "static/css/main.css"],
    ),
    (
        "Splunk", "monitoring", "medium", "CWE-200", r"Splunk|splunk",
        "Splunk web reachable.", "Require authentication and restrict the port.",
        [":8000/en-US/account/login", ":8089/services/server/info", "en-US/app/launcher/home", "en-US/account/login"],
    ),
    (
        "SolarWinds", "monitoring", "medium", "CWE-200", r"SolarWinds|Orion",
        "SolarWinds Orion reachable.", "Restrict the web console and patch.",
        ["Orion/Login.aspx", "Orion/", "SolarWinds/InformationService/v3/Json/Query"],
    ),
    (
        "PRTG", "monitoring", "medium", "CWE-200", r"PRTG|prtg",
        "PRTG reachable.", "Restrict the console and patch.",
        [":8080/", "public/login.htm", "index.htm", "api/table.json"],
    ),
    (
        "VMware vSphere", "virtualisation", "medium", "CWE-200", r"VMware|vSphere|vcenter",
        "VMware management interface reachable.", "Restrict management networks and patch.",
        ["ui/", "vsphere-client/", "sdk/", "vpx/", ":5480/"],
    ),
    (
        "Citrix Gateway", "networking", "high", "CWE-200", r"Citrix|CitrixGateway|NetScaler",
        "Citrix Gateway reachable; it has a history of pre-auth RCE.",
        "Patch immediately and restrict access.",
        ["vpn/", "Citrix/", "logon/LogonPoint/", "vpns/"],
    ),
    (
        "Fortinet FortiGate", "networking", "high", "CWE-200", r"FortiGate|Fortinet",
        "FortiGate management interface reachable.", "Restrict management access and patch.",
        ["login", "remote/login", "api/v2/monitor/system/status", ":10443/"],
    ),
    (
        "Cisco", "networking", "medium", "CWE-200", r"Cisco|cisco",
        "Cisco management interface reachable.", "Restrict management access.",
        ["web/", "level/15/exec/-", "CSCOE/", "login.html"],
    ),
    (
        "F5 BIG-IP", "networking", "high", "CWE-200", r"BIG-IP|bigip|F5 Networks",
        "F5 BIG-IP management reachable.", "Restrict management access and patch.",
        ["tmui/", "tmui/login.jsp", "mgmt/tm/sys/", "xui/"],
    ),
    (
        "Palo Alto PAN-OS", "networking", "medium", "CWE-200", r"PAN-OS|Palo Alto",
        "PAN-OS management reachable.", "Restrict management access.",
        ["php/login.php", "api/", "global-protect/login.esp"],
    ),
    (
        "Microsoft Exchange", "mail", "medium", "CWE-200", r"Outlook Web App|Exchange|owa",
        "Exchange OWA reachable; ProxyLogon-class bugs target this surface.",
        "Patch Exchange and restrict OWA to trusted networks.",
        ["owa/", "owa/auth/logon.aspx", "ecp/", "autodiscover/autodiscover.xml", "mapi/", "powershell"],
    ),
    (
        "Zimbra", "mail", "medium", "CWE-200", r"Zimbra|zimbra",
        "Zimbra webmail reachable.", "Patch Zimbra and restrict the admin console.",
        ["zimbra/", "zimbraAdmin/", "service/soap", "home/"],
    ),
    (
        "Roundcube", "mail", "low", "CWE-200", r"Roundcube|roundcube",
        "Roundcube webmail reachable.", "Keep it patched and enforce TLS.",
        ["", "?_task=login", "installer/", "CHANGELOG.md", "README.md"],
    ),
    (
        "Nextcloud", "storage", "low", "CWE-200", r"Nextcloud|nextcloud",
        "Nextcloud reachable.", "Keep it patched and enforce 2FA.",
        ["", "status.php", "ocs/v1.php/cloud/capabilities", "login", "index.php/login", "remote.php/dav"],
    ),
    (
        "ownCloud", "storage", "low", "CWE-200", r"ownCloud|owncloud",
        "ownCloud reachable.", "Keep it patched.",
        ["", "status.php", "index.php/login", "ocs/v1.php/config", "remote.php/webdav"],
    ),
    (
        "Seafile", "storage", "low", "CWE-200", r"Seafile|seafile",
        "Seafile reachable.", "Keep it patched.",
        ["", "accounts/login/", "api2/auth/ping/", "seafile/"],
    ),
    (
        "Mattermost", "collaboration", "low", "CWE-200", r"Mattermost|mattermost",
        "Mattermost reachable.", "Disable open sign-up.",
        ["", "api/v4/system/ping", "api/v4/config/client?format=old", "login"],
    ),
    (
        "Rocket.Chat", "collaboration", "low", "CWE-200", r"Rocket\.Chat|rocketchat",
        "Rocket.Chat reachable.", "Disable open registration.",
        ["", "api/info", "home", "login"],
    ),
    (
        "Odoo", "erp", "medium", "CWE-200", r"Odoo|odoo",
        "Odoo ERP reachable; the database manager can create databases.",
        "Disable the database manager and restrict /web/database/.",
        ["web/login", "web/database/manager", "web/database/selector", "web/webclient/qweb"],
    ),
    (
        "ERPNext", "erp", "low", "CWE-200", r"ERPNext|erpnext",
        "ERPNext reachable.", "Restrict the site and keep it patched.",
        ["", "login", "api/method/frappe.auth.get_logged_user", "app"],
    ),
    (
        "SuiteCRM", "crm", "low", "CWE-200", r"SuiteCRM|sugarcrm",
        "SuiteCRM reachable.", "Keep it patched and remove install/.",
        ["index.php", "install.php", "sugar_version.php", "soap.php", "upload/"],
    ),
    (
        "GLPI", "itsm", "low", "CWE-200", r"GLPI|glpi",
        "GLPI reachable.", "Keep it patched and restrict the install directory.",
        ["", "index.php", "front/login.php", "install/install.php", "config/"],
    ),
    (
        "Canvas LMS", "lms", "low", "CWE-200", r"Canvas|canvas-lms",
        "Canvas LMS reachable.", "Keep it patched.",
        ["login", "api/v1/courses", "accounts/1", "about"],
    ),
    (
        "SharePoint", "collaboration", "low", "CWE-200", r"SharePoint|_layouts",
        "SharePoint reachable.", "Restrict anonymous access.",
        ["_layouts/15/start.aspx", "_vti_bin/", "_layouts/", "sites/", "personal/"],
    ),
    (
        "DotNetNuke", "cms", "low", "CWE-200", r"DotNetNuke|DNN",
        "DotNetNuke reachable.", "Keep it patched.",
        ["", "Login", "admin/", "DesktopModules/", "Providers/"],
    ),
    (
        "Umbraco", "cms", "low", "CWE-200", r"Umbraco|umbraco",
        "Umbraco reachable.", "Restrict /umbraco.",
        ["umbraco/", "umbraco/login.aspx", "umbraco/api/", "App_Data/"],
    ),
    (
        "Sitecore", "cms", "low", "CWE-200", r"Sitecore|sitecore",
        "Sitecore reachable.", "Restrict /sitecore admin.",
        ["sitecore/", "sitecore/login", "sitecore/shell/", "sitecore/admin/"],
    ),
]

# Generic paths that are worth probing on every target.
GENERIC: list[tuple[str, str, str, str, str, str, list[str]]] = [
    (
        "Exposed development artefacts", "exposure", "medium", "CWE-538",
        r"package|module\.exports|def |import |class |function ",
        "Development artefacts are served from the web root.",
        "Deploy build output only and block the file types at the web server.",
        ["package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.json",
         "composer.lock", "Gemfile", "Gemfile.lock", "requirements.txt", "Pipfile", "poetry.lock",
         "pyproject.toml", "setup.py", "Makefile", "Dockerfile", "docker-compose.yml", ".dockerignore",
         "tsconfig.json", "webpack.config.js", "rollup.config.js", "vite.config.js", "babel.config.js",
         ".babelrc", ".eslintrc", ".eslintrc.json", ".prettierrc", "jest.config.js", "karma.conf.js",
         "gulpfile.js", "Gruntfile.js", "manifest.json", "asset-manifest.json", "stats.json"],
    ),
    (
        "Exposed CI and deployment configuration", "deployment", "medium", "CWE-538",
        r"(?m)^(name|on|jobs|stages|script|pipeline|trigger|steps|version):|image:",
        "CI pipelines reveal deployment targets, secrets names and internal hosts.",
        "Keep CI configuration out of the deployed artefact.",
        [".gitlab-ci.yml", ".travis.yml", "Jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml",
         ".circleci/config.yml", ".drone.yml", ".github/workflows/ci.yml", ".github/workflows/deploy.yml",
         ".github/workflows/main.yml", "appveyor.yml", ".gitlab/ci.yml", "cloudbuild.yaml",
         "buildspec.yml", "serverless.yml", "sam.yaml", "template.yaml", "Procfile", "now.json",
         "vercel.json", "netlify.toml", "fly.toml", "render.yaml", "railway.json"],
    ),
    (
        "Exposed infrastructure state", "deployment", "high", "CWE-538",
        r"(?m)^(apiVersion|kind|resources|provider|terraform|cluster|metadata):|\"terraform_version\"",
        "Infrastructure definitions and state files are public.",
        "Store state in an encrypted backend and never deploy manifests.",
        ["terraform.tfstate", "terraform.tfstate.backup", "terraform.tfvars", "main.tf", "variables.tf",
         "providers.tf", "outputs.tf", "k8s/deployment.yaml", "k8s/service.yaml", "helm/values.yaml",
         "helm/Chart.yaml", "ansible/playbook.yml", "ansible/inventory.ini", "inventory.ini",
         "Vagrantfile", "docker-stack.yml", "compose.yaml", "kustomization.yaml"],
    ),
    (
        "Exposed backup archives", "backup", "high", "CWE-530",
        r"",
        "A backup archive is downloadable and usually contains source and credentials.",
        "Store backups outside the web root and block archive extensions.",
        ["backup.zip", "backup.tar", "backup.tar.gz", "backup.rar", "backup.7z", "site.zip",
         "site.tar.gz", "www.zip", "www.tar.gz", "public.zip", "public_html.zip", "web.zip",
         "html.zip", "wwwroot.zip", "db.zip", "db.tar.gz", "database.zip", "dump.zip",
         "backup.sql", "db.sql", "dump.sql", "database.sql", "mysql.sql", "data.sql", "db.sql.gz",
         "dump.sql.gz", "backup.sql.gz", "old.zip", "old.tar.gz", "site.old.zip", "www.old.zip"],
    ),
    (
        "Exposed log files", "logs", "medium", "CWE-532",
        r"(?m)^\[?\d{4}-\d{2}-\d{2}|\"(GET|POST|HEAD) /|ERROR|WARN",
        "Application or access logs are served as static files.",
        "Ship logs to a collector and never write them under the document root.",
        ["error.log", "errors.log", "debug.log", "access.log", "app.log", "application.log",
         "server.log", "php_errors.log", "php-error.log", "error_log", "logs/error.log",
         "logs/access.log", "log/error.log", "log/access.log", "storage/logs/laravel.log",
         "var/log/error.log", "log.txt", "debug.txt", "output.log", "stdout.log", "stderr.log",
         "nginx.access.log", "nginx.error.log", "apache2/error.log", "httpd/error_log"],
    ),
    (
        "Exposed secret material", "secrets", "critical", "CWE-798",
        r"(?i)(password|passwd|secret|api[_-]?key|token|aws_access_key_id|BEGIN .*PRIVATE KEY)",
        "A file containing credentials or keys is publicly readable.",
        "Rotate every exposed credential immediately and remove the file.",
        [".env", ".env.local", ".env.production", ".env.development", ".env.staging", ".env.backup",
         ".env.old", ".env.save", ".env.swp", ".env.example", ".env.dist", ".env.sample",
         ".env.dev", ".env.test", ".env.prod", "env", "config.env", "secrets.yml", "secrets.json",
         ".aws/credentials", ".aws/config", ".azure/credentials", ".kube/config",
         "service-account.json", "credentials.json", "secrets.yaml", ".npmrc", ".pypirc", ".netrc",
         ".pgpass", ".my.cnf", ".htpasswd", ".s3cfg", ".boto", ".git-credentials", "id_rsa",
         "id_dsa", "id_ecdsa", "id_ed25519", ".ssh/id_rsa", ".ssh/id_ed25519"],
    ),
    (
        "Exposed version control metadata", "vcs", "high", "CWE-538",
        r"\[core\]|ref:|refs/heads|svn://|mercurial|^commit ",
        "Version-control metadata is public, which allows reconstructing the source.",
        "Block .git/.svn/.hg at the web server and deploy without metadata.",
        [".git/config", ".git/HEAD", ".git/index", ".git/logs/HEAD", ".git/packed-refs",
         ".git/refs/heads/master", ".git/refs/heads/main", ".git/description", ".gitignore",
         ".gitattributes", ".gitmodules", ".svn/entries", ".svn/wc.db", ".hg/requires", ".hg/store",
         ".bzr/README", "CVS/Entries", ".DS_Store", "Thumbs.db", "desktop.ini"],
    ),
    (
        "Exposed API documentation", "exposure", "low", "CWE-200",
        r"(?i)(swagger|openapi|redoc|\"paths\"|api reference)",
        "API documentation is public and enumerates every endpoint and parameter.",
        "Restrict API documentation to authenticated internal users.",
        ["swagger.json", "swagger.yaml", "swagger-ui.html", "swagger-ui/", "openapi.json",
         "openapi.yaml", "api-docs", "api-docs/", "api/docs", "docs/api", "redoc", "redoc.html",
         "v2/api-docs", "v3/api-docs", "api/swagger.json", "api/openapi.json", "api/v1/swagger.json",
         "api/v2/swagger.json", "docs/swagger.json", "spec/swagger.json", "apiary.apib"],
    ),
    (
        "Exposed GraphQL endpoint", "exposure", "low", "CWE-200",
        r"\"data\"|__typename|GraphQL",
        "A GraphQL endpoint answers anonymous requests.",
        "Disable introspection in production and require authentication.",
        ["graphql", "graphiql", "api/graphql", "v1/graphql", "graphql/console", "graphql.php",
         "api/graphiql", "gql"],
    ),
    (
        "Diagnostic and health endpoints", "exposure", "low", "CWE-200",
        r"(?i)(\"status\"|healthy|ok|uptime|version|\"db\")",
        "Operational endpoints are public and disclose component state.",
        "Restrict health and metrics endpoints to the internal network.",
        ["health", "healthz", "readyz", "livez", "healthcheck", "status", "status.json", "ping",
         "version", "version.json", "api/health", "api/status", "api/version", "metrics",
         "api/metrics", "debug/vars", "debug/pprof/", "pprof/", "actuator/health", "info",
         "server-status", "server-info", "nginx_status", "stub_status", "trace", "heapdump"],
    ),
    (
        "Administrative entry points", "exposure", "low", "CWE-200",
        r"(?i)(login|sign in|password|username|dashboard|admin)",
        "An administrative or login interface is reachable.",
        "Restrict administrative interfaces by IP and enforce strong authentication.",
        ["admin", "admin/", "admin.php", "admin.html", "administrator", "administrator/",
         "admin/login", "admin/login.php", "admin/index.php", "admin/dashboard", "adminpanel",
         "admin-panel", "admin_area", "adminarea", "manager", "management", "controlpanel",
         "cpanel", "dashboard", "dashboard/", "console", "console/", "webadmin", "sysadmin",
         "login", "login.php", "login.html", "signin", "sign_in", "auth/login", "user/login",
         "wp-admin", "administrator/login", "admin/account", "admin/home", "backend", "backend/",
         "panel", "panel/", "portal", "portal/", "staff", "internal", "private", "secure"],
    ),
    (
        "Editor and IDE leftovers", "exposure", "low", "CWE-538",
        r"(?i)(workspace|settings|project|editor|phpstorm|vscode)",
        "Editor configuration is public and reveals local paths.",
        "Exclude IDE directories from deployment.",
        [".vscode/settings.json", ".vscode/launch.json", ".vscode/extensions.json",
         ".idea/workspace.xml", ".idea/modules.xml", ".idea/.gitignore", "nbproject/",
         ".project", ".classpath", ".settings/", ".sublime-project", ".atom/", "*.sublime-workspace",
         ".editorconfig", ".pre-commit-config.yaml", "CODEOWNERS", ".mailmap", ".github/CODEOWNERS"],
    ),
    (
        "Cross-domain policy files", "configuration", "low", "CWE-942",
        r"cross-domain-policy|allow-access-from",
        "A cross-domain policy file grants third-party access.",
        "Review the allowed domains and remove the file if it is unused.",
        ["crossdomain.xml", "clientaccesspolicy.xml", "silverlight/clientaccesspolicy.xml"],
    ),
    (
        "Well-known metadata", "exposure", "info", "CWE-200",
        r"(?i)(issuer|contact|links|nodeinfo|change-password)",
        "Well-known metadata is public (expected, but useful for inventory).",
        "Keep only the entries you intend to publish.",
        [".well-known/security.txt", ".well-known/openid-configuration", ".well-known/change-password",
         ".well-known/nodeinfo", ".well-known/host-meta", ".well-known/webfinger",
         ".well-known/apple-app-site-association", ".well-known/assetlinks.json",
         ".well-known/matrix/server", ".well-known/matrix/client", "humans.txt", "ads.txt",
         "app-ads.txt", "robots.txt", "sitemap.xml", "sitemap_index.xml"],
    ),
    (
        "Source map exposure", "exposure", "low", "CWE-540",
        r"\"mappings\"|sourcesContent",
        "Source maps reconstruct the original client-side code.",
        "Publish source maps only to your error tracker.",
        ["static/js/main.js.map", "static/js/bundle.js.map", "app.js.map", "main.js.map",
         "bundle.js.map", "vendor.js.map", "index.js.map", "app.css.map", "styles.css.map",
         "assets/index.js.map", "_next/static/chunks/main.js.map"],
    ),
    (
        "Default and leftover pages", "exposure", "low", "CWE-538",
        r"(?i)(welcome to nginx|it works|apache2 .*default page|phpinfo|php version|test page|demo page|under construction)",
        "A default, demo or test page is reachable and often discloses the stack or an unfinished feature.",
        "Remove default, demo and test pages before going live.",
        ["index.html", "index.htm", "default.html", "default.aspx", "iisstart.htm", "test.php",
         "phpinfo.php", "info.php", "php_info.php", "test.html", "demo/", "demo.html",
         "example/", "sample/", "tmp/", "temp/", "test/", "testing/", "old/", "new/", "backup/",
         "README.md", "README.txt", "readme.html", "CHANGELOG.md", "CHANGELOG.txt", "LICENSE",
         "LICENSE.txt", "TODO", "TODO.md", "NOTES.md", "INSTALL.md", "UPGRADING.md"],
    ),
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def build() -> list[dict]:
    templates: list[dict] = []
    counter = 0
    for product, category, severity, cwe, signature, impact, remediation, paths in PRODUCTS:
        for path in paths:
            counter += 1
            templates.append(
                {
                    "id": f"zs-{counter:04d}",
                    "product": product,
                    "category": category,
                    "severity": severity,
                    "cwe": cwe,
                    "path": path,
                    "signature": signature,
                    "impact": impact,
                    "remediation": remediation,
                }
            )
    for product, category, severity, cwe, signature, impact, remediation, paths in GENERIC:
        for path in paths:
            counter += 1
            templates.append(
                {
                    "id": f"zs-{counter:04d}",
                    "product": product,
                    "category": category,
                    "severity": severity,
                    "cwe": cwe,
                    "path": path,
                    "signature": signature,
                    "impact": impact,
                    "remediation": remediation,
                }
            )
    return templates


def regenerate_probes() -> None:
    templates = build()
    # de-duplicate identical product+path pairs, keeping the highest severity
    unique: dict[tuple[str, str], dict] = {}
    for template in templates:
        key = (template["product"], template["path"])
        current = unique.get(key)
        if current is None or SEVERITY_ORDER[template["severity"]] < SEVERITY_ORDER[current["severity"]]:
            unique[key] = template
    final = sorted(unique.values(), key=lambda item: item["id"])
    payload = {
        "version": "1.0",
        "count": len(final),
        "note": (
            "One entry per HTTP probe. `signature` is matched against the response body; "
            "an empty signature means the status code alone is the evidence (used for "
            "archives and binary files)."
        ),
        "templates": final,
    }
    OUT.write_text(json.dumps(payload, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    products = len({item["product"] for item in final})
    print(f"wrote {OUT} with {len(final)} templates across {products} products")


if __name__ == "__main__":
    regenerate_probes()


# -------------------------------------------------------------------------
# from generate_coverage.py
# -------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


JS_RENDERING = """## JavaScript rendering (opt-in)

`--js-render` renders the pages the HTTP crawl already found in headless Chromium
(Playwright), then merges the result into the same crawl surface every module reads.
The checks themselves are unchanged.

| What it adds | Where it goes |
|---|---|
| Post-render DOM of each page | `CrawlResult.rendered_html` |
| Links, forms, form fields, comments and JS endpoints built by script | `links`, `forms`, `comments`, `js_endpoints` (rendered links first) |
| Same-origin XHR/fetch/document URLs the page called | `rendered_requests` and `links`, so parameters and probes reach the real API |
| Query strings the application actually uses | the parameter stage (`params`, `vuln`, `arsenal`) |
| Script bundles referenced only by the rendered DOM | `script_bodies`, fetched through the normal HTTP client |
| Rendered DOM content | `secret-in-response`, `dom-xss-sinks`, `websocket-endpoints` |
| DOM after a non-destructive click, plus the requests that click caused | `rendered_html`, `links`, `forms`, `js_endpoints` |
| Whether a payload in a parameter or fragment actually executes | `dom-xss-execution` (`--js-probe`) |
| Whether a marker typed into the page's own fields executes | `dom-xss-typed` (`--js-probe-typed`) |
| What a click chain of depth 2-3 revealed | `rendered_html`, `links`, `js_endpoints` |

| Control | Behaviour |
|---|---|
| Host allow-list | every browser request is checked before it is sent; off-host requests are aborted and recorded |
| Address policy | private, link-local and cloud-metadata addresses stay blocked, even in `--lab-mode` |
| Third-party sub-resources | blocked by default (`--js-render-third-party` opts out) |
| Request budget | per-page cap, then abort |
| Clicks | only controls outside forms, never submit/reset/navigating/state-changing ones; fresh load per chain, depth capped at 3 |
| Typed probe | inert marker only, at most five text fields, one submission per page |
| Form submission | canary values only, one submission per form, destructive paths/fields refused, needs `--i-have-authorization` |
| Login | one attempt, no retries, credentials never reported |
| Probe payloads | inert marker only: no callbacks, no cookie reads, no submissions |
| No writes | no typing and no form submission anywhere in the browser |
| Optional dependency | absent Playwright/Chromium becomes a scan note, never a failure |

**Not covered by rendering:** multi-step authenticated flows (a session can be supplied,
but the scanner does not fill a login form), sinks that need a typed value or a specific
interaction beyond a URL-carried payload, and pages that anti-bot defences refuse to serve
to headless Chromium.

## Automated login and interactions

| Capability | Flag | Records |
|---|---|---|
| Login (form / JSON / browser) | `--auth-file` with a `login:` block | `interactions[kind=login]` |
| Click chains | `--js-explore`, `--js-explore-depth` | `interactions[kind=click, click-chain]` |
| Typed-input DOM XSS | `--js-probe-typed` (+ `--submit-forms` to submit) | `dom-xss-typed` findings |
| Form submission | `--submit-forms` | `interactions[kind=form]` with the exact fields sent |

## Authenticated scanning

`--auth-file` (YAML/JSON), `--header`, `--cookie` or the `ZEROSPECTER_AUTH_FILE` /
`ZEROSPECTER_COOKIE` / `ZEROSPECTER_AUTH_HEADER` environment variables carry one session
into both transports.

| Transport | What happens |
|---|---|
| HTTP client | headers merged into every request, cookies as one `Cookie` header |
| Browser | non-cookie headers as `extra_http_headers`, cookies added for the target host only |

The profile is excluded from the report snapshot and from every note; scope, rate limits,
budgets and the no-exploitation rules are unchanged. It is one session, not a login flow.

"""

NOT_IMPLEMENTED = """\
## What ZeroSpecter does **not** do

These categories were deliberately left out. Each one either needs a destructive
action, credentials the tool does not have, or a signal that cannot be measured
from the outside without risking the target.

| Category | Why it is not implemented |
|---|---|
| HTTP request smuggling (CL.TE / TE.CL) | A desynchronisation probe can poison a shared connection for other users. The tool reports the *indicator* (conflicting framing headers, `host-header-injection` CRLF) but never sends a smuggling payload. |
| Race conditions | Proving one requires sending concurrent state-changing requests, which can double-spend or corrupt data. |
| Business logic flaws | Application-specific by definition; there is no generic safe probe. |
| Privilege escalation | Needs at least two authenticated accounts and a way to switch roles. |
| Session fixation | Needs a login flow and a second session to compare identifiers. Only the observable configuration is reported (`session-configuration`). |
| Broken function-level authorisation | Needs two roles; only unauthenticated admin reachability is reported (`access-control-indicators`). |
| Multi-tenant isolation | Needs accounts in two tenants. |
| Remote file inclusion | Would require the target to fetch a URL the tool controls; the tool has no out-of-band listener. |
| Arbitrary file write / upload exploitation | Writing a file to the target is destructive. Upload forms are reported for review only (`upload-form`). |
| Deserialisation exploitation | The tool identifies the format (`insecure-deserialization`) but never sends a gadget chain. |
| Stored XSS confirmation at scale | Requires writing data. `stored-reflection` is opt-in via `--active-forms` and only submits a harmless canary to search/comment forms. |
| Web cache deception | Needs an authenticated victim and a shared cache; only poisoning surfaces are reported. |
| Subdomain takeover | Confirming a dangling record requires fetching a third-party host, which is outside the authorised scope. The DNS observation is reported instead. |
| DNSSEC validation | Requires resolver flags that are not exposed by the standard Python resolver. |
| Credential attacks, password guessing, MFA bypass | Out of scope by design. |
| Exploitation of any kind | Out of scope by design. |

## Confidence and verification

Every finding carries two independent signals:

* **confidence** - how sure the check is of what it saw (`certain`, `high`,
  `medium`, `low`);
* **verification** - what kind of evidence backs it: `confirmed` (the behaviour
  was observed directly: error text, reflection, timing, open port),
  `observed` (a measured fact such as a missing header) or `indicator`
  (a heuristic that needs a human).

A `low` confidence / `indicator` finding is **not** a vulnerability. It is a
place to look.
"""


def regenerate_coverage() -> None:
    lines: list[str] = []
    add = lines.append

    add("# Coverage\n")
    add("_Generated from the live catalog by `tools/maintenance.py`._\n")
    add(
        f"ZeroSpecter runs **{len(CHECK_INFO)} web checks** across **{len(MODULE_SPECS)} modules**. "
        "This page states exactly what each one verifies, and what it does not.\n"
    )

    add("## Modules\n")
    add("| Module | ID | Type | Impact | Requires | Covers |")
    add("|---|---|---|---|---|---|")
    for name in MODULE_ORDER:
        spec = MODULE_SPECS[name]
        add(
            f"| {spec.title} (`{name}`) | `{spec.module_id}` | {spec.scan_type} | "
            f"{spec.impact} | {', '.join(spec.requires) or '-'} | {', '.join(spec.categories)} |"
        )
    add("")
    add(
        "`passive` modules only read what a normal visitor sees. `active` modules send "
        "crafted input. `source` modules analyse local files and never touch the network.\n"
    )

    add("## Web checks\n")
    add("| Check | Severity | CWE | CVSS | Type | What it verifies |")
    add("|---|---|---|---|---|---|")
    for meta in sorted(list_check_metadata(), key=lambda item: (item.category, item.name)):
        info = CHECK_INFO[meta.name]
        add(
            f"| `{meta.name}` | {meta.severity.value} | {info.cwe or '-'} | "
            f"{info.cvss if info.cvss is not None else '-'} | {info.scan_type} | {info.summary} |"
        )
    add("")

    add("## Static analysis rules\n")
    add(f"{len(RULES)} rules across Python, JavaScript/TypeScript, PHP, Java, Ruby, C# and configuration files.\n")
    add("| Rule | Severity | CWE | Languages | Detects |")
    add("|---|---|---|---|---|")
    for rule in RULES:
        add(
            f"| `{rule.id}` | {rule.severity} | {rule.cwe} | "
            f"{', '.join(rule.languages)} | {rule.title} |"
        )
    add("")

    add(JS_RENDERING)
    add(NOT_IMPLEMENTED)
    add("\n## Reproducing this table\n")
    add("```bash\npython3 tools/maintenance.py\nbash start --list-checks\n```")

    target = ROOT / "COVERAGE.md"
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {target} ({len(lines)} lines, {len(CHECK_INFO)} checks, {len(RULES)} rules)")


if __name__ == "__main__":
    regenerate_coverage()
