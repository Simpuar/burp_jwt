package burp.jwt.harvester;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.jwt.harvester.ui.HarvesterPanel;

/**
 * JWT Harvester — Burp Suite Extension (Montoya API)
 *
 * <p>Entry point. Burp Suite discovers this class via the jar manifest
 * attribute {@code Burp-Extension-Class}.
 */
public class JwtHarvester implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("JWT Harvester");

        HarvesterPanel panel = new HarvesterPanel(api);

        api.http().registerHttpHandler(panel);
        api.userInterface().registerSuiteTab("JWT Harvester", panel);
    }
}
