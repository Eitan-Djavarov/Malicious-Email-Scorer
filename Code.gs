/**
 * Upwind Security Scorer - Gmail Add-on
 * Modern syntax for improved readability and security awareness standards.
 */

const CONFIG = {
  BASE_URL: "https://vastly-uncondemned-hendrix.ngrok-free.dev", 
  BLACKLIST_KEY: 'app_blacklist',
  SETTINGS_KEY: 'app_settings'
};

/**
 * Main entry point for the contextual Add-on.
 * Displays the initial home card when an email is opened.
 */
function getContextualAddOn(e) {
  if (!e?.gmail) return buildErrorCard("Please open from Gmail interface.");
  
  const { messageId } = e.gmail;

  const header = CardService.newCardHeader().setTitle('SentinelShield Security');
  const section = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText("Welcome! Protect your inbox with one click:"));

  // Primary action buttons for Scan and Settings
  const buttonSet = CardService.newButtonSet()
    .addButton(CardService.newTextButton()
      .setText("SCAN")
      .setOnClickAction(CardService.newAction().setFunctionName("runScan").setParameters({ msgId: messageId })))
    .addButton(CardService.newTextButton()
      .setText("SETTINGS")
      .setOnClickAction(CardService.newAction().setFunctionName("buildSettingsCard")));

  return CardService.newCardBuilder()
    .setHeader(header)
    .addSection(section.addWidget(buttonSet))
    .build();
}

/**
 * Orchestrates the email scanning process.
 * Extracts content/metadata and communicates with the Backend.
 */
function runScan(e) {
  try {
    const { msgId } = e.parameters; 
    const message = GmailApp.getMessageById(msgId);
    const sender = String(message.getFrom() || "");
    const plainBody = String(message.getPlainBody() || "");
    
    // Construct payload with headers, body, and metadata
    const payload = {
      headers: { 
        "Authentication-Results": getAuthHeaders(message), 
        "Subject": message.getSubject() 
      },
      sender, 
      body: plainBody, 
      urls: extractUrls(plainBody),
      attachments: (message.getAttachments() || []).map(a => ({ name: String(a.getName()) })),
      is_blacklisted: isBlacklisted(sender)
    };

    // Call external API for analysis
    const result = callBackend("/analyze", payload);
    if (!result) return buildErrorCard("Server unreachable.");

    const section = CardService.newCardSection()
      .addWidget(CardService.newTextParagraph().setText(`Verdict: **${result.verdict}**`))
      .addWidget(CardService.newTextParagraph().setText(`Score: **${result.total_score}/100**`));

    // Display Explainability Signals
    (result.signals || []).forEach(({ name, description }) => {
      section.addWidget(CardService.newDecoratedText()
        .setTopLabel(name)
        .setText(description)
        .setWrapText(true));
    });

    // Option to manage personal blacklist
    const isCurrentlyBlacklisted = isBlacklisted(sender);
    section.addWidget(CardService.newTextButton()
      .setText(isCurrentlyBlacklisted ? "User is Blacklisted" : "Block Sender")
      .setDisabled(isCurrentlyBlacklisted)
      .setOnClickAction(CardService.newAction()
        .setFunctionName("toggleBlacklist")
        .setParameters({ email: sender })));

    return CardService.newCardBuilder()
      .setHeader(CardService.newCardHeader().setTitle('Scan Results'))
      .addSection(section)
      .build();

  } catch (err) { 
    return buildErrorCard(`Error: ${err.message}`); 
  }
}

/**
 * Builds the Settings card for security policy management.
 * Allows users to manage thresholds and view history.
 */
function buildSettingsCard() {
  const props = PropertiesService.getUserProperties();
  const { threshold } = JSON.parse(props.getProperty(CONFIG.SETTINGS_KEY) || '{"threshold": 75}');
  
  // Security Policy Selection
  const configSection = CardService.newCardSection()
    .setHeader("Security Policy")
    .addWidget(CardService.newSelectionInput()
      .setType(CardService.SelectionInputType.DROPDOWN)
      .setTitle("Threshold")
      .setFieldName("threshold")
      .addItem("Low (90)", "90", threshold == 90)
      .addItem("Medium (75)", "75", threshold == 75)
      .addItem("High (50)", "50", threshold == 50))
    .addWidget(CardService.newTextButton()
      .setText("Save Policy")
      .setOnClickAction(CardService.newAction().setFunctionName("saveSettings")));

  // Navigation for Data Management (History & Blacklist)
  const navSection = CardService.newCardSection()
    .setHeader("Data Management")
    .addWidget(CardService.newTextButton()
      .setText("View History")
      .setOnClickAction(CardService.newAction().setFunctionName("showHistoryFromDB")))
    .addWidget(CardService.newTextButton()
      .setText("Manage Blacklist")
      .setOnClickAction(CardService.newAction().setFunctionName("buildBlacklistCard")));

  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('Settings'))
    .addSection(configSection)
    .addSection(navSection)
    .build();
}

/**
 * Handles HTTP communication with the Backend server.
 * Includes ngrok bypass headers for demonstration purposes.
 */
function callBackend(endpoint, payload) {
  const options = { 
    method: payload ? "post" : "get", 
    contentType: "application/json", 
    headers: { "ngrok-skip-browser-warning": "true" }, 
    muteHttpExceptions: true 
  };
  
  if (payload) options.payload = JSON.stringify(payload);
  
  try {
    const response = UrlFetchApp.fetch(`${CONFIG.BASE_URL}${endpoint}`, options);
    return response.getResponseCode() === 200 ? JSON.parse(response.getContentText()) : null;
  } catch (e) { 
    return null; 
  }
}

/**
 * Retrieves and displays scan history from the Backend database.
 */
function showHistoryFromDB() {
  const data = callBackend("/history");
  const section = CardService.newCardSection();

  if (data?.history?.length > 0) {
    data.history.forEach(({ time, sender, score, verdict }) => {
      section.addWidget(CardService.newDecoratedText()
        .setTopLabel(time)
        .setText(sender)
        .setBottomLabel(`Score: ${score} | ${verdict}`));
    });
  } else { 
    section.addWidget(CardService.newTextParagraph().setText("No records found.")); 
  }

  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('History (DB)'))
    .addSection(section)
    .build();
}

/**
 * UI for managing the user-defined personal blacklist.
 */
function buildBlacklistCard() {
  const list = JSON.parse(PropertiesService.getUserProperties().getProperty(CONFIG.BLACKLIST_KEY) || '[]');
  const section = CardService.newCardSection().setHeader("Blacklist Management");

  if (list.length === 0) {
    section.addWidget(CardService.newTextParagraph().setText("Blacklist is empty."));
  }

  list.forEach(email => {
    section.addWidget(CardService.newDecoratedText()
      .setText(email)
      .setButton(CardService.newTextButton()
        .setText("Remove")
        .setOnClickAction(CardService.newAction()
          .setFunctionName("toggleBlacklist")
          .setParameters({ email, fromSettings: "true" }))));
  });

  return CardService.newCardBuilder().addSection(section).build();
}

/**
 * Logic for adding/removing emails from the persistent blacklist.
 */
function toggleBlacklist(e) {
  const { email, fromSettings } = e.parameters;
  const props = PropertiesService.getUserProperties();
  let list = JSON.parse(props.getProperty(CONFIG.BLACKLIST_KEY) || '[]');
  
  const index = list.indexOf(email);
  if (index === -1) list.push(email); 
  else list.splice(index, 1);
  
  props.setProperty(CONFIG.BLACKLIST_KEY, JSON.stringify(list));
  
  const navigation = fromSettings === "true" 
    ? CardService.newNavigation().updateCard(buildBlacklistCard()) 
    : CardService.newNavigation().popCard();

  return CardService.newActionResponseBuilder()
    .setNotification(CardService.newNotification().setText("Preference Updated"))
    .setNavigation(navigation)
    .build();
}

/**
 * Saves global security policy settings.
 */
function saveSettings(e) {
  const threshold = parseInt(e.formInput.threshold);
  PropertiesService.getUserProperties().setProperty(CONFIG.SETTINGS_KEY, JSON.stringify({ threshold }));
  
  return CardService.newActionResponseBuilder()
    .setNotification(CardService.newNotification().setText("Policy Saved Successfully"))
    .build();
}

/**
 * Checks if a sender exists in the user's local blacklist.
 */
function isBlacklisted(email) {
  const list = JSON.parse(PropertiesService.getUserProperties().getProperty(CONFIG.BLACKLIST_KEY) || '[]');
  return list.includes(String(email));
}

/**
 * Extracts Authentication-Results from raw email headers.
 */
function getAuthHeaders(msg) {
  try {
    return msg.getRawContent().match(/Authentication-Results:.*/i)?.[0] || "None";
  } catch(e) { 
    return "None"; 
  }
}

/**
 * Utility to extract URLs from the email body for inspection.
 */
function extractUrls(text) {
  return String(text).match(/https?:\/\/[^\s"'>]+/g) || [];
}

/**
 * Generic error card builder for UX consistency.
 */
function buildErrorCard(message) {
  return CardService.newCardBuilder()
    .addSection(CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText(message)))
    .build();
}