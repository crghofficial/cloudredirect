# Using Your Own Google Cloud OAuth Client (Optional)

By default, CloudRedirect uses its built-in Google Drive OAuth client. Most users do not need to change anything—your existing Google Drive sign-in continues to work as before.

This guide is for advanced users who want CloudRedirect to use their own personal Google Cloud project and OAuth 2.0 Desktop client.

## Before you switch: important notes

- **Old saves will not appear under a new OAuth client (`drive.file` isolation):**
  CloudRedirect requests only the minimal `https://www.googleapis.com/auth/drive.file` scope so it cannot read unrelated files in your Google Drive. Because Google isolates `drive.file` access per OAuth client, a new OAuth client **cannot see** the `CloudRedirect` folder or saves created by the built-in OAuth client (or by another OAuth client).
  - Switching does **not** delete or modify your existing saves or your default sign-in.
  - Before activating custom OAuth, CloudRedirect checks whether an existing `CloudRedirect` folder is visible and asks for confirmation if none is found.
  - You can switch back to **Default OAuth** at any time in **Cloud Provider → Advanced Settings** to return to your previous Google Drive space.
- **Sharing saves across Windows and Linux (or multiple PCs):**
  Every machine that should share the same Google Drive saves must use the **same Google account** and the **same OAuth Client ID and Client Secret** (for example, by importing the same downloaded OAuth JSON file on both PCs).
- **Quotas and billing:**
  Using your own Google Cloud project separates your Google Drive API usage from other CloudRedirect users, because Drive API quotas are tracked per Google Cloud project and per user. However, Google still enforces per-project and per-user quota limits (and may change quotas or terms at any time), so using a personal project does **not** guarantee zero quota errors or permanent free availability.

---

## Step 1: Create a Google Cloud project and enable Google Drive API

1. Open [Google Cloud Console](https://console.cloud.google.com/) and sign in with your Google account.
2. Create a new project (for example, `CloudRedirect Personal`) and select it.
3. Go to **APIs & Services → Library**, search for **Google Drive API**, and click **Enable**.

## Step 2: Configure the OAuth consent screen

1. In Google Cloud Console, open **APIs & Services → OAuth consent screen** (also shown as **Google Auth Platform** in the newer console layout).
2. Complete the initial setup:
   - **App name:** anything recognizable to you (e.g., `CloudRedirect Personal`).
   - **User Type / Audience:** choose **External** (for personal `@gmail.com` accounts).
   - Add your email address for support and developer contact.
3. Under **Scopes / Data Access**, add:
   - `https://www.googleapis.com/auth/drive.file`
   *(CloudRedirect only uses this single non-sensitive scope.)*
4. Under **Test users** (or **Audience → Test users**), add your own Google account email address if you keep the app in **Testing** mode.

### Testing mode vs. In Production (7-day refresh token expiry)

- **Testing mode:** Refresh tokens issued while an external OAuth app is in **Testing** status expire after **7 days**. You will need to sign in again in CloudRedirect once per week.
- **In Production (unverified, personal use):** Switching **Publishing status** to **In Production** removes the 7-day expiry (refresh tokens still expire if revoked, unused for 6 months, or if more than 100 refresh tokens are issued for the same client/account).
  - Because `drive.file` is a **non-sensitive** scope, Google does not require full restricted-scope verification for personal use.
  - When signing in to an unverified personal app, Google may display an **"Unverified app"** warning screen; click **Advanced → Go to \<Your App Name\>** only when you recognize your own project.
  - Tokens created while the app was in **Testing** mode keep their 7-day lifetime—sign in again after switching to **In Production** to issue a new refresh token.

## Step 3: Create a Desktop app OAuth 2.0 Client ID

1. Go to **APIs & Services → Credentials** (or **Google Auth Platform → Clients**).
2. Click **Create Credentials → OAuth client ID** (or **Create Client**).
3. Choose **Application type: Desktop app** and give it a name (e.g., `CloudRedirect Desktop`).
4. Click **Create**, then click **Download JSON** to save the `client_secret_*.json` file.

> **Security note:** Treat your OAuth Client Secret and downloaded JSON file like private credentials. Do not commit them to GitHub, paste them in public logs/issues, or share them publicly.

## Step 4: Configure CloudRedirect

1. Open the CloudRedirect app (Windows or Linux) and go to **Cloud Provider**.
2. Select **Google Drive**.
3. Expand **Advanced Settings** (collapsed by default).
4. Click **Import Google OAuth JSON...** and select the downloaded `client_secret_*.json` file (or paste your **OAuth Client ID** and **OAuth Client Secret** manually).
5. Click **Sign in with Custom OAuth** and complete sign-in in your browser.
   - CloudRedirect verifies the new credentials against the Google Drive API before changing your active configuration. If sign-in or verification fails, your existing working session is left untouched.
   - If you already had saves or a default sign-in and no existing `CloudRedirect` folder is visible to the new client, CloudRedirect will ask you to confirm before switching.
6. Restart Steam so the new OAuth client takes effect.

## Switching back to Default OAuth

Open **Cloud Provider → Google Drive → Advanced Settings** and click **Use Default OAuth**. Your default sign-in token and previous Google Drive space are preserved separately and restored without touching your custom credentials (use **Clear Custom Credentials** if you also want to remove the saved custom client and its token).
