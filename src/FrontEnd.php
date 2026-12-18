<?php
/**
 * This file is a part of the phpMussel\FrontEnd package.
 * Homepage: https://phpmussel.github.io/
 *
 * PHPMUSSEL COPYRIGHT 2013 AND BEYOND BY THE PHPMUSSEL TEAM.
 *
 * License: GNU/GPLv2
 * @see LICENSE.txt
 *
 * This file: Front-end handler (last modified: 2026.12.18).
 */

namespace phpMussel\FrontEnd;

class FrontEnd
{
    /**
     * @var string A path for any custom front-end asset files.
     */
    public $CustomAssetsPath = '';

    /**
     * @var array The query parts (needed for determining which view to select).
     */
    public $QueryVariables = [];

    /**
     * @var array The path for front-end pages.
     */
    public $PagesPath = '';

    /**
     * @var int Minimum salt length for generateSalt().
     */
    public const GENERATE_SALT_MIN_LEN = 32;

    /**
     * @var int Maximum salt length for generateSalt().
     */
    public const GENERATE_SALT_MAX_LEN = 72;

    /**
     * @var int Earliest permitted byte for generateSalt().
     */
    public const GENERATE_SALT_MIN_CHR = 1;

    /**
     * @var int Latest permitted byte for generateSalt().
     */
    public const GENERATE_SALT_MAX_CHR = 255;

    /**
     * @var \phpMussel\Core\Loader The instantiated loader object.
     */
    private $Loader;

    /**
     * @var \phpMussel\Core\Scanner The instantiated scanner object.
     */
    private $Scanner;

    /**
     * @var \Maikuolan\Common\NumberFormatter Used to format numbers according
     *      to the specified configuration.
     */
    private $NumberFormatter;

    /**
     * @var string The path to the front-end asset files.
     */
    private $AssetsPath = __DIR__ . \DIRECTORY_SEPARATOR . '..' . \DIRECTORY_SEPARATOR . 'assets' . \DIRECTORY_SEPARATOR;

    /**
     * @var string The path to the front-end L10N files.
     */
    private $L10NPath = __DIR__ . \DIRECTORY_SEPARATOR . '..' . \DIRECTORY_SEPARATOR . 'l10n' . \DIRECTORY_SEPARATOR;

    /**
     * @var string|int The default hash algorithm to use (int for PHP < 7.4;
     *      string for PHP >= 7.4).
     */
    private $DefaultAlgo;

    /**
     * @var string Derived from HTTP_HOST (used for writing cookies).
     */
    private $Host = '';

    /**
     * @var string Optional post-derived override for HTTP_HOST-derived values.
     */
    private $HostnameOverride = '';

    /**
     * @var int The current user state.
     * -1 = Attempted to log in, but login failed (e.g., due to bad credentials).
     *  0 = Not logged in.
     *  1 = Logged in.
     *  2 = Logged in, but awaiting two-factor authentication.
     */
    private $UserState = 0;

    /**
     * @var int User permissions.
     *  0 = Not logged in, or awaiting two-factor authentication.
     *  1 = Complete access.
     *  2 = Logs access only.
     */
    private $Permissions = 0;

    /**
     * @var array User permissions map.
     */
    private $PermissionsMap = [];

    /**
     * @var string Will be populated by the current session data.
     */
    private $ThisSession = '';

    /**
     * @var string The default password hash ("password").
     */
    private $DefaultPassword = '$2y$10$FPF5Im9MELEvF5AYuuRMSO.QKoYVpsiu1YU9aDClgrU57XtLof/dK';

    /**
     * @var string The currently logged in user.
     */
    private $User = '';

    /**
     * @var int Lowest possible two-factor authentication code.
     */
    private const TWO_FACTOR_MIN_INT = 10000000;

    /**
     * @var int Highest possible two-factor authentication code.
     */
    private const TWO_FACTOR_MAX_INT = 99999999;

    /**
     * @var int How many seconds until a session expires.
     */
    private const SESSION_TTL = 604800;

    /**
     * @var int How many seconds until a two-factor authentication codes expire.
     */
    private const TWO_FACTOR_TTL = 600;

    /**
     * Construct the front-end instance.
     *
     * @param \phpMussel\Core\Loader $Loader The instantiated loader object, passed by reference.
     * @param \phpMussel\Core\Scanner $Scanner The instantiated scanner object, passed by reference.
     * @return void
     */
    public function __construct(\phpMussel\Core\Loader &$Loader, \phpMussel\Core\Scanner &$Scanner)
    {
        /** Link the loader to this instance. */
        $this->Loader = &$Loader;

        /** Link the scanner to this instance. */
        $this->Scanner = &$Scanner;
        $this->Scanner->CalledFrom = 'FrontEnd';

        /** Load phpMussel front-end handler configuration defaults and perform fallbacks. */
        if (
            \is_readable($this->AssetsPath . 'config.yml') &&
            $Configuration = $this->Loader->readFile($this->AssetsPath . 'config.yml')
        ) {
            $Defaults = [];
            $this->Loader->YAML->process($Configuration, $Defaults);
            $this->Loader->fallback($Defaults);
            $this->Loader->ConfigurationDefaults = \array_merge_recursive($this->Loader->ConfigurationDefaults, $Defaults);
        }

        /** Load YAML references. */
        if (
            \is_readable($this->AssetsPath . 'references.yml') &&
            $References = $this->Loader->readFile($this->AssetsPath . 'references.yml')
        ) {
            $ReferencesArray = [];
            $this->Loader->YAML->process($References, $ReferencesArray);
            $this->Loader->YAML->Refs = $ReferencesArray;
            $this->Loader->YAML->Refs['Config Defaults'] = &$this->Loader->ConfigurationDefaults;
        }

        /** Register log paths. */
        $this->Loader->InstanceCache['LogPaths'][] = $this->Loader->Configuration['frontend']['frontend_log'];

        /** Load phpMussel front-end handler L10N data. */
        $this->Loader->loadL10N($this->L10NPath);

        /** Instantiate the NumberFormatter object. */
        $this->NumberFormatter = new \Maikuolan\Common\NumberFormatter($this->Loader->Configuration['frontend']['numbers']);

        /** Set default hashing algorithm. */
        $this->DefaultAlgo = (
            !empty($this->Loader->Configuration['frontend']['default_algo']) &&
            \defined($this->Loader->Configuration['frontend']['default_algo'])
        ) ? constant($this->Loader->Configuration['frontend']['default_algo']) : \PASSWORD_DEFAULT;

        /** Process the request query parts (if it exists). */
        if (!empty($_SERVER['QUERY_STRING'])) {
            \parse_str($_SERVER['QUERY_STRING'], $QueryVariables);
        } else {
            $QueryVariables = [];
        }

        /** Set it to the instance. */
        if (\is_array($QueryVariables) && !empty($QueryVariables)) {
            $this->QueryVariables = $QueryVariables;
        }

        /** Fallback for which view to select. */
        if (empty($this->QueryVariables['phpmussel-page'])) {
            $this->QueryVariables['phpmussel-page'] = '';
        }

        /** Fetch domain segment of HTTP_HOST (needed for writing cookies safely). */
        $this->Host = empty($_SERVER['HTTP_HOST']) ? '' : (
            \strpos($_SERVER['HTTP_HOST'], ':') === false ? $_SERVER['HTTP_HOST'] : \substr($_SERVER['HTTP_HOST'], 0, \strpos($_SERVER['HTTP_HOST'], ':'))
        );

        /** Allow post override of HTTP_HOST (assists with proxied front-end pages). */
        $this->HostnameOverride = $_POST['hostname'] ?? '';
    }

    /**
     * View a page.
     *
     * @param string $Page Which page to use (defers to that defined by the
     *      query when not supplied by the call).
     * @return void
     */
    public function view(string $Page = ''): void
    {
        /** Brute-force protection. */
        if ((
            ($LoginAttempts = (int)$this->Loader->Cache->getEntry('LoginAttempts' . $this->Loader->IPAddr)) &&
            ($LoginAttempts >= $this->Loader->Configuration['frontend']['max_login_attempts'])
        ) || (
            ($Failed2FA = (int)$this->Loader->Cache->getEntry('Failed2FA' . $this->Loader->IPAddr)) &&
            ($Failed2FA >= $this->Loader->Configuration['frontend']['max_login_attempts'])
        )) {
            \header('Content-Type: text/plain');
            echo '[phpMussel] ' . $this->Loader->L10N->getString('response.Maximum number of login attempts exceeded');
            return;
        }

        /** Pages path. */
        $this->PagesPath = __DIR__ . \DIRECTORY_SEPARATOR . 'pages' . \DIRECTORY_SEPARATOR;

        /** Apply fallback. */
        if ($Page === '') {
            $Page = $this->QueryVariables['phpmussel-page'];
        }

        /** Populate common page variables. */
        $FE = [
            /** "Generated by ..." line. */
            'GeneratedBy' => \sprintf(
                $this->Loader->L10N->getString('label.Generated by %s'),
                '<div class="txtRd" dir="ltr">' . $this->Loader->ScriptIdent . '</div>'
            ),

            /** Main front-end HTML template file. */
            'Template' => $this->Loader->readFile($this->getAssetPath('frontend.html')),

            /** Populated by front-end JavaScript data as per needed. */
            'JS' => '',

            /** Custom header data. */
            'CustomHeader' => $this->Loader->Configuration['frontend']['custom_header'],

            /** Custom footer data. */
            'CustomFooter' => $this->Loader->Configuration['frontend']['custom_footer'],

            /** Current default language. */
            'FE_Lang' => $this->Loader->L10NAccepted,

            /** Font magnification. */
            'magnification' => $this->Loader->Configuration['frontend']['magnification'],

            /** Define active configuration file. */
            'ActiveConfigFile' => $this->canonical($this->Loader->ConfigurationPath),

            /** The current time and date. */
            'DateTime' => $this->Loader->timeFormat($this->Loader->Time, $this->Loader->Configuration['core']['time_format']),

            /** How the script identifies itself. */
            'ScriptIdent' => $this->Loader->ScriptIdent,

            /** The currently configured theme. */
            'theme' => $this->Loader->Configuration['frontend']['theme'],

            /** The currently configured theme mode. */
            'theme_mode' => $this->Loader->Configuration['frontend']['theme_mode'],

            /** The currently configured theme mode's effects. */
            'theme_mode_effects' => $this->Loader->ConfigurationDefaults['frontend']['theme_mode']['effects'][$this->Loader->Configuration['frontend']['theme_mode']] ?? '',

            /** Will be populated by messages reflecting the current request state. */
            'state_msg' => '',

            /** Used to log out. */
            'LogoutButton' => \sprintf(
                '<form action="?phpmussel-page=logout" method="POST" class="inline">%s%s<input type="submit" id="logoutbutton" value="%s" class="auto" /></form>',
                '<input name="hostname" id="hostnameoverride" type="hidden" value="" />',
                '<script type="text/javascript">document.getElementById(\'hostnameoverride\').value=window.location.hostname;</script>',
                $this->Loader->L10N->getString('link.Log Out')
            ),

            /** Used to return home. */
            'HomeButton' => \sprintf(
                '<form action="?" method="GET" class="inline"><input type="submit" id="homebutton" value="%s" class="auto" /></form>',
                $this->Loader->L10N->getString('link.Home')
            ),

            /** The user agent of the current request. */
            'UA' => $_SERVER['HTTP_USER_AGENT'] ?? '',

            /** The IP address of the current request. */
            'YourIP' => $this->Loader->IPAddr,

            /** Asynchronous mode. */
            'ASYNC' => !empty($_POST['ASYNC']),

            /** Will be populated by the page title. */
            'FE_Title' => '',

            /** Make some of the link references available to the main front-end array. */
            'Links.Documentation' => $this->Loader->YAML->Refs['Links']['Documentation'],
            'Links.Website' => $this->Loader->YAML->Refs['Links']['Website'],

            /** To be populated by warnings. */
            'Warnings' => [],

            /** Set the current request's form target. */
            'FormTarget' => $_POST['phpmussel-form-target'] ?? ''
        ];

        if ($Page === 'config') {
            /** Fix for immediate display of freshly updated theme selection. */
            if (!empty($_POST['config_frontend_theme']) && !\preg_match('~[^a-z]~', $_POST['config_frontend_theme']) && ($_POST['config_frontend_theme'] === 'default' ?: \file_exists($this->AssetsPath . $_POST['config_frontend_theme'] . \DIRECTORY_SEPARATOR . 'frontend.css'))) {
                $FE['theme'] = $_POST['config_frontend_theme'];
            }

            /** Fix for immediate display of freshly updated theme mode selection. */
            if (!empty($_POST['config_frontend_theme_mode']) && isset($this->Loader->ConfigurationDefaults['frontend']['theme_mode']['choices'][$_POST['config_frontend_theme_mode']])) {
                $FE['theme_mode'] = $_POST['config_frontend_theme_mode'];
            }
        }

        /** Populated by [Home | Log Out] by default; Replaced by [Log Out] for some specific pages (e.g., the homepage). */
        $FE['bNav'] = $FE['HomeButton'] . $FE['LogoutButton'];

        /** Warns if maintenance mode is enabled. */
        if ($this->Loader->Configuration['core']['maintenance_mode']) {
            $FE['Warnings'][] = $this->Loader->L10N->getString('warning.Maintenance mode is enabled');
        }

        /** Warns if no signature files are active. */
        if (empty($this->Loader->Configuration['signatures']['active'])) {
            $FE['Warnings'][] = $this->Loader->L10N->getString('warning.No signature files are active');
        }

        /** Menu toggle JavaScript, needed by some front-end pages. */
        $MenuToggle =
            '<script type="text/javascript">var i,toggler=document.getElementsByClassName("comCat");' .
            'for(i=0;i<toggler.length;i++)toggler[i].addEventListener("click",function(){' .
            'this.parentElement.querySelector(".comSub").classList.toggle("active"),' .
            'this.getAttribute("aria-expanded")!==null&&this.setAttribute("aria-expanded",this.getAttribute("aria-expanded")==="false"?"true":"false"),' .
            '!this.classList.toggle("caret-down")&&this.classList.toggle("caret-up")&&setTimeout(function(t){t.classList.toggle("caret-up")},500,this)})</script>';

        /** A fix for correctly displaying LTR/RTL text. */
        if ($this->Loader->L10N->Directionality !== 'rtl') {
            $this->Loader->L10N->Data['Text Direction'] = 'ltr';
            $FE['FE_Align'] = 'left';
            $FE['FE_Align_Reverse'] = 'right';
            $FE['FE_Align_Mode'] = 'lr';
            $FE['Half_Border'] = 'solid solid none none';
            $FE['90deg'] = '90deg';
            $FE['caretTransformBefore'] = 'transform:rotate(0) scaleX(1);position:relative;top:2px;left:0px;filter:drop-shadow(0 0 0 rgba(0,0,0,0)) drop-shadow(0 0 0 rgba(0,0,0,0))';
            $FE['caretTransformAfter'] = 'transform:rotate(90deg) scaleX(0.4);position:relative;top:4px;left:10px;filter:drop-shadow(0 6px 0 rgba(0,0,0,0.7)) drop-shadow(0 12px 0 rgba(0,0,0,0.4))';
            $FE['cnrRadius'] = '0 12px';
        } else {
            $this->Loader->L10N->Data['Text Direction'] = 'rtl';
            $FE['FE_Align'] = 'right';
            $FE['FE_Align_Reverse'] = 'left';
            $FE['FE_Align_Mode'] = 'rl';
            $FE['Half_Border'] = 'solid none none solid';
            $FE['90deg'] = '270deg';
            $FE['caretTransformBefore'] = 'transform:rotate(0) scaleX(1);position:relative;top:2px;right:0px;filter:drop-shadow(0 0 0 rgba(0,0,0,0)) drop-shadow(0 0 0 rgba(0,0,0,0))';
            $FE['caretTransformAfter'] = 'transform:rotate(90deg) scaleX(0.4);position:relative;top:4px;right:10px;filter:drop-shadow(0 -6px 0 rgba(0,0,0,0.7)) drop-shadow(0 -12px 0 rgba(0,0,0,0.4))';
            $FE['cnrRadius'] = '12px 0';
        }

        /** Fire event: "frontend_before_page". */
        $this->Loader->Events->fireEvent('frontend_before_page', '', $FE);

        /** A simple passthru for non-private theme images and related data. */
        if (!empty($this->QueryVariables['phpmussel-asset'])) {
            $this->eTaggable($this->QueryVariables['phpmussel-asset']);
        }

        /** A simple passthru for the front-end CSS. */
        if ($Page === 'css') {
            $this->eTaggable('frontend.css', function ($AssetData) use (&$FE) {
                if (!empty($this->QueryVariables['theme-mode'])) {
                    $FE['theme_mode_effects'] = $this->Loader->ConfigurationDefaults['frontend']['theme_mode']['effects'][$this->QueryVariables['theme-mode']] ?? '';
                }
                return $this->embedAssets($this->Loader->parse($FE, $AssetData, true));
            });
        }

        /** A simple passthru for the favicon. */
        if ($Page === 'favicon') {
            $FavIconData = $this->Loader->getFavicon();
            $OldETag = $_SERVER['HTTP_IF_NONE_MATCH'] ?? '';
            $NewETag = \hash('sha256', $FavIconData) . '-' . \strlen($FavIconData);
            \header('ETag: "' . $NewETag . '"');
            \header('Expires: ' . \gmdate('D, d M Y H:i:s T', $this->Loader->Time + 2592000));
            if (\preg_match('~(?:^|, )(?:"' . $NewETag . '"|' . $NewETag . ')(?:$|, )~', $OldETag)) {
                \header('HTTP/1.0 304 Not Modified');
                \header('HTTP/1.1 304 Not Modified');
                \header('Status: 304 Not Modified');
                die;
            }
            \header('Content-Type: image/png');
            echo $FavIconData;
            die;
        }

        /** Attempt to log the user in. */
        if ($FE['FormTarget'] === 'login') {
            $this->UserState = -1;
            if (!empty($_POST['username']) && empty($_POST['password'])) {
                $FE['state_msg'] = $this->Loader->L10N->getString('response.Password field empty');
            } elseif (empty($_POST['username']) && !empty($_POST['password'])) {
                $FE['state_msg'] = $this->Loader->L10N->getString('response.Username field empty');
            } elseif (!empty($_POST['username']) && !empty($_POST['password'])) {
                $ConfigUserPath = 'user.' . $_POST['username'];
                if (isset(
                    $this->Loader->Configuration[$ConfigUserPath]['password'],
                    $this->Loader->Configuration[$ConfigUserPath]['permissions']
                ) &&
                    !empty($this->Loader->Configuration[$ConfigUserPath]['password']) &&
                    !empty($this->Loader->Configuration[$ConfigUserPath]['permissions'])
                ) {
                    if (\password_verify($_POST['password'], $this->Loader->Configuration[$ConfigUserPath]['password'])) {
                        $this->Loader->Cache->deleteEntry('LoginAttempts' . $this->Loader->IPAddr);
                        $this->Permissions = (int)$this->Loader->Configuration[$ConfigUserPath]['permissions'];
                        $TryUser = $_POST['username'];
                        $SessionKey = \hash('sha256', $this->generateSalt());
                        $Cookie = $_POST['username'] . $SessionKey;
                        \setcookie('PHPMUSSEL-ADMIN', $Cookie, $this->Loader->Time + self::SESSION_TTL, '/', $this->HostnameOverride ?: $this->Host, false, true);
                        $this->ThisSession = $TryUser . ',' . \password_hash($SessionKey, $this->DefaultAlgo);

                        /** Prepare 2FA email. */
                        if (
                            !empty($this->Loader->InstanceCache['enable_two_factor']) &&
                            \preg_match('~^.+@.+$~', $TryUser) &&
                            ($TwoFactorMessage = $this->Loader->L10N->getString('msg_template_2fa')) &&
                            ($TwoFactorSubject = $this->Loader->L10N->getString('msg_subject_2fa'))
                        ) {
                            if ($this->Loader->Events->assigned('sendMail')) {
                                $TwoFactorState = ['Number' => $this->twoFactorNumber()];
                                $TwoFactorState['Hash'] = \password_hash($TwoFactorState['Number'], $this->DefaultAlgo);
                                $this->Loader->Cache->setEntry('TwoFactorState:' . $Cookie, '0' . $TwoFactorState['Hash'], self::TWO_FACTOR_TTL);
                                $TwoFactorState['Template'] = \sprintf($TwoFactorMessage, $TryUser, $TwoFactorState['Number']);
                                if (\preg_match('~^[^<>]+<[^<>]+>$~', $TryUser)) {
                                    $TwoFactorState['Name'] = \trim(\preg_replace('~^([^<>]+)<[^<>]+>$~', '\1', $TryUser));
                                    $TwoFactorState['Address'] = \trim(\preg_replace('~^[^<>]+<([^<>]+)>$~', '\1', $TryUser));
                                } else {
                                    $TwoFactorState['Name'] = \trim($TryUser);
                                    $TwoFactorState['Address'] = $TwoFactorState['Name'];
                                }
                                $EventData = [
                                    [['Name' => $TwoFactorState['Name'], 'Address' => $TwoFactorState['Address']]],
                                    $TwoFactorSubject,
                                    $TwoFactorState['Template'],
                                    \strip_tags($TwoFactorState['Template']),
                                    ''
                                ];
                                $this->Loader->Events->fireEvent('sendMail', '', ...$EventData);
                                unset($EventData);
                                $this->UserState = 2;
                            } else {
                                $FE['state_msg'] = $this->Loader->L10N->getString('response.Unable to send two-factor authentication code because an email event handler isn_t available');
                            }
                        } else {
                            $this->UserState = 1;
                        }
                        $this->Loader->Cache->setEntry($Cookie, $this->ThisSession, self::SESSION_TTL);
                    } else {
                        $TryUser = $_POST['username'];
                        $FE['state_msg'] = $this->Loader->L10N->getString('response.Invalid password');
                    }
                } else {
                    $TryUser = $_POST['username'];
                    $FE['state_msg'] = $this->Loader->L10N->getString('response.Username doesn_t exist');
                }
            }

            if ($FE['state_msg']) {
                $LoginAttempts++;
                $TimeToAdd = ($LoginAttempts > 4) ? ($LoginAttempts - 4) * 86400 : 86400;
                $this->Loader->Cache->setEntry('LoginAttempts' . $this->Loader->IPAddr, $LoginAttempts, $TimeToAdd ?: 86400);
                $LoggerMessage = $FE['state_msg'];
            } else {
                $this->User = $TryUser;
                $LoggerMessage = $this->Loader->L10N->getString(!empty($this->Loader->InstanceCache['enable_two_factor']) && $this->UserState === 2 ? 'label.Logged in, 2FA pending' : 'label.Logged in');
            }

            /** Safer for the front-end logger. */
            $TryUser = \preg_replace('~[\x00-\x1F]~', '', $TryUser ?? $this->User);

            /** Handle front-end logging. */
            $this->frontendLogger($this->Loader->IPAddr, $TryUser, $LoggerMessage ?? '');
        } elseif (!empty($_COOKIE['PHPMUSSEL-ADMIN'])) {
            $this->UserState = -1;
            if (
                ($TrySession = $this->Loader->Cache->getEntry($_COOKIE['PHPMUSSEL-ADMIN'])) &&
                ($SessionDel = \strpos($TrySession, ',')) !== false
            ) {
                $SessionHash = \substr($TrySession, $SessionDel + 1);
                $SessionUser = \substr($TrySession, 0, $SessionDel);
            }
            if (!empty($SessionHash) && !empty($SessionUser)) {
                $SessionUserLen = \strlen($SessionUser);
                $SessionKey = \substr($_COOKIE['PHPMUSSEL-ADMIN'], $SessionUserLen);
                $CookieUser = \substr($_COOKIE['PHPMUSSEL-ADMIN'], 0, $SessionUserLen);
                $ConfigUserPath = 'user.' . $CookieUser;
                if ($CookieUser === $SessionUser && \password_verify($SessionKey, $SessionHash) && isset($this->Loader->Configuration[$ConfigUserPath]['permissions'])) {
                    $this->Permissions = (int)$this->Loader->Configuration[$ConfigUserPath]['permissions'];
                    $this->User = $SessionUser;

                    /** Handle 2FA stuff here. */
                    if (!empty($this->Loader->InstanceCache['enable_two_factor']) && \preg_match('~^.+@.+$~', $SessionUser)) {
                        $TwoFactorState = $this->Loader->Cache->getEntry('TwoFactorState:' . $_COOKIE['PHPMUSSEL-ADMIN']);
                        $Try = (int)\substr($TwoFactorState, 0, 1);
                        $this->UserState = ((int)$Try === 1) ? 1 : 2;
                        if ($this->UserState === 2 && $FE['FormTarget'] === '2fa' && !empty($_POST['2fa'])) {
                            /** User has submitted a 2FA code. Attempt to verify it. */
                            if (\password_verify($_POST['2fa'], \substr($TwoFactorState, 1))) {
                                $this->Loader->Cache->setEntry('TwoFactorState:' . $_COOKIE['PHPMUSSEL-ADMIN'], '1', self::SESSION_TTL);
                                $this->UserState = 1;
                            }
                        }
                    } else {
                        $this->UserState = 1;
                    }

                    /** Revert permissions if not authenticated. */
                    if ($this->UserState !== 1) {
                        $this->Permissions = 0;
                    }
                }
            }

            /** In case of 2FA form submission. */
            if ($FE['FormTarget'] === '2fa' && !empty($_POST['2fa'])) {
                if ($this->UserState === 2) {
                    $Failed2FA++;
                    $this->Loader->Cache->setEntry('Failed2FA' . $this->Loader->IPAddr, $Failed2FA, ($Failed2FA > 4) ? ($Failed2FA - 4) * 86400 : 86400);
                    $this->frontendLogger($this->Loader->IPAddr, $SessionUser, $this->Loader->L10N->getString('response.Incorrect 2FA code entered'));
                    $FE['state_msg'] = '<div class="txtRd">' . $this->Loader->L10N->getString('response.Incorrect 2FA code entered') . '<br /><br /></div>';
                } else {
                    $this->Loader->Cache->deleteEntry('Failed2FA' . $this->Loader->IPAddr);
                    $this->frontendLogger($this->Loader->IPAddr, $SessionUser, $this->Loader->L10N->getString('response.Successfully authenticated'));
                }
            }

            /** Cleanup. */
            unset($TimeToAdd, $Failed2FA, $Try, $TwoFactorState, $ConfigUserPath, $CookieUser, $SessionKey, $SessionUserLen, $SessionUser, $SessionHash, $SessionDel, $TrySession);
        }

        /** The user is attempting an asynchronous request without adequate permissions. */
        if ($FE['ASYNC'] && $this->UserState !== 1) {
            \header('HTTP/1.0 403 Forbidden');
            \header('HTTP/1.1 403 Forbidden');
            \header('Status: 403 Forbidden');
            echo $this->Loader->L10N->getString('response.Permissions not adequate to perform asynchronous requests');
            return;
        }

        /** Executed only for users that are logged in or awaiting two-factor authentication. */
        if ($this->UserState === 1 || $this->UserState === 2) {
            /** Log the user out. */
            if ($Page === 'logout') {
                $this->Loader->Cache->deleteEntry($_COOKIE['PHPMUSSEL-ADMIN']);
                $this->Loader->Cache->deleteEntry('TwoFactorState:' . $_COOKIE['PHPMUSSEL-ADMIN']);
                $this->ThisSession = '';
                $this->UserState = 0;
                $this->Permissions = 0;
                \setcookie('PHPMUSSEL-ADMIN', '', -1, '/', $this->HostnameOverride ?: $this->Host, false, true);
                $this->frontendLogger($this->Loader->IPAddr, $this->User, $this->Loader->L10N->getString('label.Logged out'));
                $this->User = '';
            }

            /** Page navigation menu. */
            $FE['nav'] = $this->Permissions > 0 ? $this->Loader->parse($FE, $this->Loader->readFile($this->getAssetPath('_nav.html')), true) : '';
        }

        /** Map permissions flags from permissions integer. */
        $this->PermissionsMap = $this->flagIntToArray(['Complete access' => false, 'Logs' => false, 'Statistics' => false, 'Signature Information' => false, 'Upload Testing' => false, 'Glossary' => false], $this->Permissions);
        if ($this->PermissionsMap['Complete access']) {
            $this->PermissionsMap['Logs'] = true;
            $this->PermissionsMap['Statistics'] = true;
            $this->PermissionsMap['Signature Information'] = true;
            $this->PermissionsMap['Upload Testing'] = true;
            $this->PermissionsMap['Glossary'] = true;
        }

        /** The user hasn't logged in, or hasn't authenticated yet. */
        if ($this->UserState !== 1) {
            /** Hide warnings from non-logged in users. */
            $FE['Warnings'] = '';

            if ($this->UserState === 2) {
                $this->initialPrepwork($FE, $this->Loader->L10N->getString('label.Login'));

                /** Provide the option to log out (omit home link). */
                $FE['bNav'] = $FE['LogoutButton'];

                /** Aesthetic spacer. */
                $FE['2fa_status_spacer'] = empty($FE['state_msg']) ? '' : '<br /><br />';

                /** Show them the two-factor authentication page. */
                $FE['FE_Content'] = $this->Loader->parse($FE, $this->Loader->readFile($this->getAssetPath('_2fa.html')), true);
            } else {
                $this->initialPrepwork($FE, $this->Loader->L10N->getString('label.Login'), '', false);

                /** Omit the log out and home links. */
                $FE['bNav'] = '';

                /** Format error message. */
                if (!empty($FE['state_msg'])) {
                    $FE['state_msg'] = '<div class="txtRd">' . $FE['state_msg'] . '<br /><br /></div>';
                }

                /** Show them the login page. */
                $FE['FE_Content'] = $this->Loader->parse($FE, $this->Loader->readFile($this->getAssetPath('_login.html')), true);
            }
            /** Send output. */
            echo $this->sendOutput($FE);
            return;
        }

        /**
         * The user has logged in, but hasn't selected anything to view. Show them the
         * front-end home page.
         */
        if ($Page === '') {
            /** Page initial prepwork. */
            $this->initialPrepwork($FE, $this->Loader->L10N->getString('link.Home'), $this->Loader->L10N->getString('tip.Home'));

            /** phpMussel version used. */
            $FE['ScriptVersion'] = $this->Loader->ScriptVersion;

            /** PHP version used. */
            $FE['info_php'] = \PHP_VERSION;

            /** SAPI used. */
            $FE['info_sapi'] = \php_sapi_name();

            /** Operating system used. */
            $FE['info_os'] = \php_uname();

            /** Provide the option to log out (omit home link). */
            $FE['bNav'] = $FE['LogoutButton'];

            /** Where to find remote version information? */
            $RemoteVerPath = 'https://raw.githubusercontent.com/Maikuolan/Compatibility-Charts/gh-pages/';

            /** Fetch remote phpMussel version information and cache it if necessary. */
            if (!($RemoteYAMLphpMussel = $this->Loader->Cache->getEntry('phpmussel-ver.yaml'))) {
                $RemoteYAMLphpMussel = $this->Loader->Request->request($RemoteVerPath . 'phpmussel-ver.yaml', [], 8);
                $this->Loader->Cache->setEntry('phpmussel-ver.yaml', $RemoteYAMLphpMussel ?: '-', 86400);
            }

            /** Process remote phpMussel version information. */
            if (empty($RemoteYAMLphpMussel)) {
                /** phpMussel latest stable. */
                $FE['info_phpmussel_stable'] = $this->Loader->L10N->getString('response.Error');

                /** phpMussel latest unstable. */
                $FE['info_phpmussel_unstable'] = $this->Loader->L10N->getString('response.Error');

                /** phpMussel branch latest stable. */
                $FE['info_phpmussel_branch'] = $this->Loader->L10N->getString('response.Error');
            } else {
                $RemoteYAMLphpMusselArray = [];
                $this->Loader->YAML->process($RemoteYAMLphpMussel, $RemoteYAMLphpMusselArray);

                /** phpMussel latest stable. */
                $FE['info_phpmussel_stable'] = empty($RemoteYAMLphpMusselArray['Stable']) ?
                    $this->Loader->L10N->getString('response.Error') : $RemoteYAMLphpMusselArray['Stable'];

                /** phpMussel latest unstable. */
                $FE['info_phpmussel_unstable'] = empty($RemoteYAMLphpMusselArray['Unstable']) ?
                    $this->Loader->L10N->getString('response.Error') : $RemoteYAMLphpMusselArray['Unstable'];

                /** phpMussel branch latest stable. */
                if ($ThisBranch = \substr($FE['ScriptVersion'], 0, \strpos($FE['ScriptVersion'], '.') ?: 0)) {
                    $ThisBranch = 'v' . ($ThisBranch ?: 1);
                    $FE['info_phpmussel_branch'] = empty($RemoteYAMLphpMusselArray['Branch'][$ThisBranch]['Latest']) ?
                        $this->Loader->L10N->getString('response.Error') : $RemoteYAMLphpMusselArray['Branch'][$ThisBranch]['Latest'];
                } else {
                    $FE['info_php_branch'] = $this->Loader->L10N->getString('response.Error');
                }
            }

            /** Cleanup. */
            unset($RemoteYAMLphpMusselArray, $RemoteYAMLphpMussel);

            /** Fetch remote PHP version information and cache it if necessary. */
            if (!($RemoteYamlPHP = $this->Loader->Cache->getEntry('php-ver.yaml'))) {
                $RemoteYamlPHP = $this->Loader->Request->request($RemoteVerPath . 'php-ver.yaml', [], 8);
                $this->Loader->Cache->setEntry('php-ver.yaml', $RemoteYamlPHP ?: '-', 86400);
            }

            /** Process remote PHP version information. */
            if (empty($RemoteYamlPHP)) {
                /** PHP latest stable. */
                $FE['info_php_stable'] = $this->Loader->L10N->getString('response.Error');

                /** PHP latest unstable. */
                $FE['info_php_unstable'] = $this->Loader->L10N->getString('response.Error');

                /** PHP branch latest stable. */
                $FE['info_php_branch'] = $this->Loader->L10N->getString('response.Error');
            } else {
                $RemoteYamlPhpArray = [];
                $this->Loader->YAML->process($RemoteYamlPHP, $RemoteYamlPhpArray);

                /** PHP latest stable. */
                $FE['info_php_stable'] = $RemoteYamlPhpArray['Stable'] ?? $this->Loader->L10N->getString('response.Error');

                /** PHP latest unstable. */
                $FE['info_php_unstable'] = $RemoteYamlPhpArray['Unstable'] ?? $this->Loader->L10N->getString('response.Error');

                /** PHP branch latest stable. */
                $ThisBranch = 'php' . \PHP_MAJOR_VERSION . \PHP_MINOR_VERSION;
                $FE['info_php_branch'] = $RemoteYamlPhpArray['Branch'][$ThisBranch]['Latest'] ?? $this->Loader->L10N->getString('response.Error');
            }

            /** Cleanup. */
            unset($RemoteYamlPhpArray, $RemoteYamlPHP, $ThisBranch, $RemoteVerPath);

            /** Extension availability. */
            $FE['Extensions'] = [];
            $FE['ExtensionsCopyData'] = '';
            foreach ([
                ['Lib' => 'pcre', 'Name' => 'PCRE'],
                ['Lib' => 'curl', 'Name' => 'cURL'],
                ['Lib' => 'apcu', 'Name' => 'APCu'],
                ['Lib' => 'memcached', 'Name' => 'Memcached'],
                ['Lib' => 'redis', 'Name' => 'Redis'],
                ['Lib' => 'pdo', 'Name' => 'PDO', 'Drivers' => (\class_exists('\PDO') ? \PDO::getAvailableDrivers() : [])],
                ['Lib' => 'bz2', 'Name' => 'Bz2'],
                ['Lib' => 'lzf', 'Name' => 'Lzf'],
                ['Lib' => 'rar', 'Name' => 'Rar'],
                ['Lib' => 'zip', 'Name' => 'Zip']
            ] as $ThisExtension) {
                if (\extension_loaded($ThisExtension['Lib'])) {
                    $ExtensionVersion = (new \ReflectionExtension($ThisExtension['Lib']))->getVersion();
                    $ThisResponse = $this->Loader->L10N->getString('response._Yes') . ' (' . $ExtensionVersion . ')';
                    if (!empty($ThisExtension['Drivers'])) {
                        $ThisResponse .= ', {' . \implode(', ', $ThisExtension['Drivers']) . '}';
                    }
                    $FE['ExtensionsCopyData'] .= $this->ltrInRtf(
                        \sprintf('- %s➡%s\n', $ThisExtension['Name'], $ThisResponse)
                    );
                    $ThisResponse = '<span class="txtGn">' . $ThisResponse . '</span>';
                } else {
                    $FE['ExtensionsCopyData'] .= $this->ltrInRtf(
                        \sprintf('- %s➡%s\n', $ThisExtension['Name'], $this->Loader->L10N->getString('response._No'))
                    );
                    $ThisResponse = '<span class="txtRd">' . $this->Loader->L10N->getString('response._No') . '</span>';
                }
                $FE['Extensions'][] = '    <li><small>' . $this->ltrInRtf(\sprintf(
                    '%s➡%s',
                    $ThisExtension['Name'],
                    $ThisResponse
                )) . '</small></li>';
            }
            $FE['Extensions'] = \implode("\n", $FE['Extensions']);
            $FE['ExtensionIsAvailable'] = $this->ltrInRtf(
                $this->Loader->L10N->getString('label.Extension') . '➡' . $this->Loader->L10N->getString('label.Installed Available')
            );
            unset($ExtensionVersion, $ThisResponse, $ThisExtension);

            /** Build clipboard data. */
            $FE['HomeCopyData'] = \sprintf(
                '%1$s\n\n- %2$s %3$s\n- %4$s %5$s\n- %6$s %7$s\n- %8$s %9$s\n\n- %10$s %11$s\n- %4$s %12$s\n- %6$s %13$s\n- %8$s %14$s\n- %15$s %16$s\n\n%17$s\n%18$s',
                $this->Loader->L10N->getString('label.System information'),
                $this->Loader->L10N->getString('label.phpMussel version used'),
                $FE['ScriptVersion'],
                $this->Loader->L10N->getString('label.Branch latest stable'),
                $FE['info_phpmussel_branch'],
                $this->Loader->L10N->getString('label.Latest stable'),
                $FE['info_phpmussel_stable'],
                $this->Loader->L10N->getString('label.Latest unstable'),
                $FE['info_phpmussel_unstable'],
                $this->Loader->L10N->getString('label.PHP version used'),
                $FE['info_php'],
                $FE['info_php_branch'],
                $FE['info_php_stable'],
                $FE['info_php_unstable'],
                $this->Loader->L10N->getString('label.SAPI used'),
                $FE['info_sapi'],
                $FE['ExtensionIsAvailable'],
                $FE['ExtensionsCopyData']
            );

            /** Parse output. */
            $FE['FE_Content'] = $this->Loader->parse($FE, $this->Loader->readFile($this->getAssetPath('_home.html')), true) . $MenuToggle;

            /** Send output. */
            echo $this->sendOutput($FE);
            return;
        }

        /** Strip out unexpected bytes here for security. */
        $Page = \preg_replace('~[^\dA-Za-z-]~', '', $Page);

        /** Load the page. */
        if (!$this->Loader->isReserved($Page) && \is_readable($this->PagesPath . $Page . '.php')) {
            require_once $this->PagesPath . $Page . '.php';
        }
    }

    /**
     * Generates a list of all currently existing logs.
     *
     * @return array The logs list.
     */
    public function logsRecursiveList(): array
    {
        $Arr = [];
        foreach ($this->Loader->InstanceCache['LogPaths'] as $LogPath) {
            if ((\strpos($LogPath, '{') === false && \strpos($LogPath, '}') === false)) {
                if (\is_file($LogPath) && \is_readable($LogPath)) {
                    $Arr[] = $LogPath;
                }
                continue;
            }
            foreach ($this->Loader->resolvePaths($LogPath) as $Item) {
                $Arr[] = $Item;
            }
        }
        $Items = [];
        foreach ($Arr as $Item) {
            $Items[$Item] = \filesize($Item);
            $this->formatFilesize($Items[$Item]);
        }
        \ksort($Items);
        return $Items;
    }

    /**
     * Traversal detection.
     *
     * @param string $Path The path to check for traversal.
     * @return bool True when the path is traversal-free. False when traversal has been detected.
     */
    public function freeFromTraversal(string $Path): bool
    {
        return !\preg_match(
            '~(?:[^\da-z\p{L}\p{N}\p{M}\p{P}\p{S}\p{Z}.]|[\\\\/?&=]|^)\.\.+(?:[^\da-z\p{L}\p{N}\p{M}\p{P}\p{S}\p{Z}.]|[\\\\/?&=]|$)|/\.+(?:[^\da-z\p{L}\p{N}\p{M}\p{P}\p{S}\p{Z}.]|[\\\\/?&=]|$)|(?:[^\da-z\p{L}\p{N}\p{M}\p{P}\p{S}\p{Z}.]|[\\\\/])\.+/|[\x01-\x1F]~i',
            \str_ireplace(
                ['%25', '%20', '%21', '%22', '%23', '%24', '%26', '%27', '%28', '%29', '%2a', '%2b', '%2c', '%2d', '%2e', '%2f', '%3a', '%3b', '%3c', '%3d', '%3e', '%3f', '%5b', '%5c', '%5d', '%5e', '%5f', '%60', '\\'],
                ['%', ' ', '!', '"', '#', '$', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/', ':', ';', '<', '=', '>', '?', '[', '/', ']', '^', '_', '`', '/'],
                $Path
            )
        );
    }

    /**
     * Format filesize information.
     *
     * @param int $Filesize
     * @param int $Markers Whether to include positive/negative markers.
     *      1 = Negative only. 2 = Positive only. 3 = Both.
     * @return void
     */
    private function formatFilesize(int &$Filesize, int $Markers = 0): void
    {
        if ($Filesize < 0) {
            $Filesize *= -1;
            $Marker = $Markers === 1 || $Markers === 3 ? '-' : '';
        } else {
            $Marker = $Markers === 2 || $Markers === 3 ? '+' : '';
        }
        $Scale = ['field.size.bytes', 'field.size.KB', 'field.size.MB', 'field.size.GB', 'field.size.TB', 'field.size.PB'];
        $Iterate = 0;
        while ($Filesize > 1024) {
            $Filesize /= 1024;
            $Iterate++;
            if ($Iterate > 4) {
                break;
            }
        }
        $Filesize = $Marker . $this->NumberFormatter->format($Filesize, ($Iterate === 0) ? 0 : 2) . ' ' . $this->Loader->L10N->getPlural($Filesize, $Scale[$Iterate]);
    }

    /**
     * Filter the available hash algorithms provided by the configuration page on
     * the basis of their availability.
     *
     * @param string $ChoiceKey Hash algorithm.
     * @return bool Available/Unavailable.
     */
    private function filterByDefined(string $ChoiceKey): bool
    {
        return \defined($ChoiceKey);
    }

    /**
     * Get the appropriate path for a specified asset as per the defined theme.
     *
     * @param string $Asset The asset filename.
     * @param bool $CanFail Is failure acceptable? (Default: False)
     * @throws Exception if the asset can't be found.
     * @return string The asset path.
     */
    private function getAssetPath(string $Asset, bool $CanFail = false): string
    {
        /** Guard against unsafe paths and traversal attacks. */
        if (\preg_match('~[^\da-z._]~i', $Asset) || !$this->freeFromTraversal($Asset)) {
            return '';
        }

        /** Custom assets. */
        if ($this->CustomAssetsPath) {
            $Try = $this->Loader->buildPath($this->CustomAssetsPath . \DIRECTORY_SEPARATOR . $Asset);
            if (\is_readable($Try)) {
                return $Try;
            }
        }

        /** Non-default theme assets. */
        if (
            $this->Loader->Configuration['frontend']['theme'] !== 'default' &&
            \is_readable($this->AssetsPath . $this->Loader->Configuration['frontend']['theme'] . \DIRECTORY_SEPARATOR . $Asset)
        ) {
            return $this->AssetsPath . $this->Loader->Configuration['frontend']['theme'] . \DIRECTORY_SEPARATOR . $Asset;
        }

        /** Default theme assets. */
        if (\is_readable($this->AssetsPath . 'default' . \DIRECTORY_SEPARATOR . $Asset)) {
            return $this->AssetsPath . 'default' . \DIRECTORY_SEPARATOR . $Asset;
        }

        /** Front-end assets base directory assets. */
        if (\is_readable($this->AssetsPath . $Asset)) {
            return $this->AssetsPath . $Asset;
        }

        /** Failure. */
        if ($CanFail) {
            return '';
        }
        throw new \Exception('Asset not found');
    }

    /**
     * JavaScript code for localising numbers locally.
     *
     * @return string The JavaScript code.
     */
    private function numberJs(): string
    {
        return \sprintf(
            $this->Loader->readFile($this->getAssetPath('numberJs.js')),
            $this->NumberFormatter->getSetJSON($this->NumberFormatter->ConversionSet),
            $this->NumberFormatter->GroupSeparator,
            $this->NumberFormatter->GroupSize,
            $this->NumberFormatter->GroupOffset,
            $this->NumberFormatter->DecimalSeparator,
            $this->NumberFormatter->Base
        );
    }

    /**
     * Quarantined file list generator (returns an array of quarantined files).
     *
     * @return array An array of quarantined files.
     */
    private function quarantineRecursiveList(): array
    {
        /** Guard against missing or unwritable quarantine directory. */
        if (!$this->Loader->QuarantinePath) {
            return [];
        }

        $Arr = [];
        $Key = -1;
        $Offset = \strlen($this->Loader->QuarantinePath);
        $List = new \LimitIterator(new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(
            $this->Loader->QuarantinePath,
            \RecursiveDirectoryIterator::FOLLOW_SYMLINKS | \RecursiveDirectoryIterator::SKIP_DOTS | \RecursiveDirectoryIterator::UNIX_PATHS
        ), \RecursiveIteratorIterator::SELF_FIRST), 0, 1000);
        foreach ($List as $Item => $List) {
            /** Skips if not a quarantined file. */
            if (\strtolower(\substr($Item, -4)) !== '.qfu' || \is_dir($Item) || !\is_file($Item) || !\is_readable($Item)) {
                continue;
            }

            /** Deletes all files in quarantine. */
            if (!empty($_POST['DeleteAll'])) {
                $DeleteMe = \substr($Item, $Offset);
                $FE['state_msg'] .= '<code>' . $DeleteMe . '</code> ' . $this->Loader->L10N->getString(
                    \unlink($this->Loader->QuarantinePath . $DeleteMe) ? 'response.File successfully deleted' : 'response.Failed to delete'
                ) . '<br />';
                continue;
            }

            $Key++;
            $Arr[$Key] = [
                'QFU-Name' => \substr($Item, $Offset),
                'QFU-JS-ID' => \substr($Item, $Offset, -4),
                'QFU-Size' => \filesize($Item)
            ];
            $this->formatFilesize($Arr[$Key]['QFU-Size']);
            $Head = $this->Loader->readFile($Item);

            /** Upload date/time. */
            $Arr[$Key]['Upload-Date'] = (
                ($DatePos = \strpos($Head, 'Time/Date Uploaded: ')) !== false
            ) ? $this->Loader->timeFormat(
                (int)\substr($Head, $DatePos + 20, 16),
                $this->Loader->Configuration['core']['time_format']
            ) : '<span class="txtRd">' . $this->Loader->L10N->getString('field.Unknown') . '</span>';

            /** Upload origin. */
            $Arr[$Key]['Upload-Origin'] = (
                ($OriginStartPos = \strpos($Head, 'Uploaded From: ')) !== false &&
                ($OriginEndPos = \strpos($Head, ' ', $OriginStartPos + 15)) !== false
            ) ? \substr($Head, $OriginStartPos + 15, $OriginEndPos - $OriginStartPos - 15) : '<span class="txtRd">' . $this->Loader->L10N->getString('field.Unknown') . '</span>';

            /** If the phpMussel QFU (Quarantined File Upload) header isn't found, it probably isn't a quarantined file. */
            if (($HeadPos = \strpos($Head, "\xA1phpMussel\x21")) !== false && (\substr($Head, $HeadPos + 31, 1) === "\1")) {
                $Head = \substr($Head, $HeadPos);
                $Arr[$Key]['Upload-MD5'] = \bin2hex(\substr($Head, 11, 16));
                $Arr[$Key]['Upload-Size'] = $this->Loader->unpackSafe('l*', \substr($Head, 27, 4));
                $Arr[$Key]['Upload-Size'] = isset($Arr[$Key]['Upload-Size'][1]) ? (int)$Arr[$Key]['Upload-Size'][1] : 0;
                $this->formatFilesize($Arr[$Key]['Upload-Size']);
            } else {
                $Arr[$Key]['Upload-MD5'] = '<span class="txtRd">' . $this->Loader->L10N->getString('field.Unknown') . '</span>';
                $Arr[$Key]['Upload-Size'] = '<span class="txtRd">' . $this->Loader->L10N->getString('field.Unknown') . '</span>';
            }

            /** Appends Virus Total search URL for this hash onto the hash. */
            if (\strlen($Arr[$Key]['Upload-MD5']) === 32) {
                $Arr[$Key]['Upload-MD5'] = \sprintf(
                    '<a href="https://www.virustotal.com/#/file/%1$s" rel="noopener noreferrer external">%1$s</a>',
                    $Arr[$Key]['Upload-MD5']
                );
            }
        }
        return $Arr;
    }

    /**
     * Restore a quarantined file (returns the restored file data or false on failure).
     *
     * @param string $File Path to the file to be restored.
     * @param string $Key The quarantine key used to quarantine the file.
     * @return string The content of the restored file, or an empty string on failure.
     */
    private function quarantineRestore(string $File, string $Key): string
    {
        /** Set default value. */
        $this->InstanceCache['RestoreStatus'] = 1;

        /** Guard. */
        if ($File === '' || $Key === '') {
            return '';
        }

        /** Fetch data. */
        $Data = $this->Loader->readFile($File);

        /** Guard against empty data and fetch headers. */
        if ($Data === '' || ($HeadPos = \strpos($Data, "\xA1phpMussel\x21")) === false || \substr($Data, $HeadPos + 31, 1) !== "\1") {
            $this->InstanceCache['RestoreStatus'] = 2;
            return '';
        }

        $Data = \substr($Data, $HeadPos);
        $UploadMD5 = \bin2hex(\substr($Data, 11, 16));
        $UploadSize = $this->Loader->unpackSafe('l*', \substr($Data, 27, 4));
        $UploadSize = isset($UploadSize[1]) ? (int)$UploadSize[1] : 0;
        $Data = \substr($Data, 32);
        $DataLen = \strlen($Data);
        if ($Key < 128) {
            $Key = $this->Loader->hexSafe(\hash('sha512', $Key) . \hash('whirlpool', $Key));
        }
        $KeyLen = \strlen($Key);
        $Output = '';
        $Cycle = 0;
        while ($Cycle < $DataLen) {
            for ($Inner = 0; $Inner < $KeyLen; $Inner++, $Cycle++) {
                if (\strlen($Output) >= $UploadSize) {
                    break 2;
                }
                $L = \substr($Data, $Cycle, 1);
                $R = \substr($Key, $Inner, 1);
                $Output .= ($L === false ? "\0" : $L) ^ ($R === false ? "\0" : $R);
            }
        }
        $Output = \gzinflate($Output);
        if (empty($Output) || \hash('md5', $Output) !== $UploadMD5) {
            $this->InstanceCache['RestoreStatus'] = 3;
            return '';
        }
        $this->InstanceCache['RestoreStatus'] = 0;
        return (string)$Output;
    }

    /**
     * Normalise linebreaks.
     *
     * @param string $Data The data to normalise.
     * @return void
     */
    private function normaliseLinebreaks(string &$Data): void
    {
        if (\strpos($Data, "\r")) {
            $Data = (\strpos($Data, "\r\n") !== false) ? \str_replace("\r", '', $Data) : \str_replace("\r", "\n", $Data);
        }
    }

    /**
     * Assign some basic variables (initial prepwork for most front-end pages).
     *
     * @param array $FE Any front-end variables needed for the output.
     * @param string $Title The page title.
     * @param string $Tips The page "tip" to include ("Hello username! Here you can...").
     * @param bool $JS Whether to include the standard front-end JavaScript boilerplate.
     * @return void
     */
    private function initialPrepwork(array &$FE, string $Title = '', string $Tips = '', bool $JS = true): void
    {
        /** Set page title. */
        $FE['FE_Title'] = 'phpMussel – ' . $Title;

        /** Fetch and prepare username. */
        if ($Username = ($this->User ?? '')) {
            $Username = \preg_replace('~^([^<>]+)<[^<>]+>$~', '\1', $Username);
            if (($AtChar = \strpos($Username, '@')) !== false) {
                $Username = \substr($Username, 0, $AtChar);
            }
        }

        /** Prepare page greeting. */
        $FE['Greeting'] = \sprintf($this->Loader->L10N->getString('tip.Greeting'), $Username);

        /** Prepare page tooltip/description. */
        $FE['FE_Tip'] = $this->Loader->parse([], $Tips);

        /** Load main front-end JavaScript data. */
        $FE['JS'] = $JS ? "\n" . $this->Loader->readFile($this->getAssetPath('scripts.js')) : '';
    }

    /**
     * Send page output for front-end pages (plus some other final prepwork).
     *
     * @param array $FE Any front-end variables needed for the output.
     * @return string Page output.
     */
    private function sendOutput(array &$FE): string
    {
        if ($FE['JS']) {
            $FE['JS'] = "\n<script type=\"text/javascript\">" . $FE['JS'] . '</script>';
        }
        $Template = \str_replace('{FE_Content}', $FE['FE_Content'], $FE['Template']);
        $Labels = [];
        $Segments = [];
        if ($this->UserState === 1 || $this->UserState === 2) {
            $Labels[] = 'Logged In';
            $Segments[] = 'Logged Out';
        } else {
            $Labels[] = 'Logged Out';
            $Segments[] = 'Logged In';
        }
        foreach ($this->PermissionsMap as $Key => $Value) {
            if ($Value) {
                $Labels[] = $Key;
            } else {
                $Segments[] = $Key;
            }
        }
        foreach ($Labels as $Label) {
            $Template = \str_replace(['<!-- ' . $Label . ' Begin -->', '<!-- ' . $Label . ' End -->'], '', $Template);
        }
        foreach ($Segments as $Segment) {
            while ($Before = $Template) {
                $BPos = \strpos($Template, '<!-- ' . $Segment . ' Begin -->');
                $EPos = $BPos === false ? false : \strpos($Template, '<!-- ' . $Segment . ' End -->', $BPos);
                if ($BPos !== false && $EPos !== false) {
                    $Template = \substr($Template, 0, $BPos) . \substr($Template, $EPos + \strlen($Segment) + 13);
                }
                if ($Template === $Before) {
                    break;
                }
            }
        }

        /** Prepare warnings. */
        if (isset($FE['Warnings']) && \is_array($FE['Warnings'])) {
            /** Default password warning. */
            if ($this->User !== '' && isset($this->Loader->Configuration['user.' . $this->User]['password']) && $this->Loader->Configuration['user.' . $this->User]['password'] === $this->DefaultPassword) {
                $FE['Warnings'][] = $this->Loader->L10N->getString('warning.Using the default password');
            }

            $FE['Warnings'] = \count($FE['Warnings']) ? "\n<div class=\"center\"><div class=\"warning\">" . \implode("</div>\n<div class=\"warning\">", $FE['Warnings']) . '</div></div><hr />' : '';
        }

        return $this->embedAssets($this->Loader->parse($FE, $Template, true));
    }

    /**
     * Generates JavaScript snippets for confirmation prompts for front-end actions.
     *
     * @param string $Action The action being taken to be confirmed.
     * @param string $Form The ID of the form to be submitted when the action is confirmed.
     * @return string The JavaScript snippet.
     */
    private function generateConfirm(string $Action, string $Form): string
    {
        $Confirm = \str_replace(["'", '"'], ["\'", '\x22'], \sprintf($this->Loader->L10N->getString('confirm.Action'), $Action));
        return 'javascript:confirm(\'' . $Confirm . '\')&&document.getElementById(\'' . $Form . '\').submit()';
    }

    /**
     * A quicker way to add entries to the front-end log file.
     *
     * @param string $IPAddr The IP address triggering the log event.
     * @param string $User The user triggering the log event.
     * @param string $Message The message to be logged.
     * @return void
     */
    private function frontendLogger(string $IPAddr, string $User, string $Message): void
    {
        /** Guard. */
        if (
            $this->Loader->Configuration['frontend']['frontend_log'] === '' ||
            ($File = $this->Loader->buildPath($this->Loader->Configuration['frontend']['frontend_log'])) === ''
        ) {
            return;
        }

        $Data = $this->Loader->Configuration['legal']['pseudonymise_ip_addresses'] ? $this->Loader->pseudonymiseIP($IPAddr) : $IPAddr;
        $Data .= ' - ' . $this->Loader->timeFormat($this->Loader->Time, $this->Loader->Configuration['core']['time_format']) . ' - "' . $User . '" - ' . $Message . "\n";

        $Truncate = $this->Loader->readBytes($this->Loader->Configuration['core']['truncate']);
        $WriteMode = (!\file_exists($File) || ($Truncate > 0 && \filesize($File) >= $Truncate)) ? 'wb' : 'ab';
        $Handle = \fopen($File, $WriteMode);
        \fwrite($Handle, $Data);
        \fclose($Handle);
        $this->Loader->logRotation($this->Loader->Configuration['frontend']['frontend_log']);
    }

    /**
     * Generates very simple 8-digit numbers used for 2FA.
     *
     * @return int An 8-digit number.
     */
    private function twoFactorNumber(): int
    {
        try {
            $Key = \random_int(self::TWO_FACTOR_MIN_INT, self::TWO_FACTOR_MAX_INT);
        } catch (\Exception $e) {
            $Key = \rand(self::TWO_FACTOR_MIN_INT, self::TWO_FACTOR_MAX_INT);
        }
        return $Key;
    }

    /**
     * Generate a clickable list from an array (used by the cache data page).
     *
     * @param array $Arr The array to convert from.
     * @param string $DeleteKey The key to use for async calls to delete a cache entry.
     * @param int $Depth Current cache entry list depth.
     * @param string $ParentKey An optional key of the parent data source.
     * @param string $ListSection An optional HTML ID for the parent data source.
     * @return string The generated clickable list.
     */
    private function arrayToClickableList(array $Arr = [], string $DeleteKey = '', int $Depth = 0, string $ParentKey = '', string $ListSection = ''): string
    {
        if ($Depth === 0) {
            $this->Loader->InstanceCache['ListGroups'] = [];
            $NewArr = [];
            foreach ($Arr as $Key => $Value) {
                $Matches = [];
                if (\preg_match('~^([^-]+)-(.+)$~', $Key, $Matches) && !isset($Arr[$Matches[1]])) {
                    if (!isset($NewArr[$Matches[1]])) {
                        $NewArr[$Matches[1]] = [];
                        $this->Loader->InstanceCache['ListGroups'][$Matches[1]] = true;
                    }
                    $NewArr[$Matches[1]][$Matches[2]] = $Value;
                    continue;
                }
                $NewArr[$Key] = $Value;
            }
            $Arr = $NewArr;
            unset($NewArr);
        }
        $Output = '';
        $Count = \count($Arr);
        foreach ($Arr as $Key => $Value) {
            if ((\is_string($Value) && !$this->Loader->Demojibakefier->checkConformity($Value)) || \is_null($Value)) {
                continue;
            }
            if ($Depth === 1 && isset($this->Loader->InstanceCache['ListGroups'][$ParentKey])) {
                $Delete = \sprintf(
                    ' – (<span onclick="javascript:%1$s(\'%2$s\'%3$s)"><code><span class="smicon red delete" title="%4$s"></span><span class="s smicontxt">%4$s</span></code></span>)',
                    $DeleteKey,
                    \addslashes($ParentKey . '-' . $Key),
                    $ListSection === '' ? '' : ',\'' . $ListSection . '\'',
                    $this->Loader->L10N->getString('field.Delete')
                );
                $Output .= '<span id="' . \addslashes($ParentKey . '-' . $Key) . 'Container' . $ListSection . '">';
            } elseif ($Depth === 0) {
                $Delete = \sprintf(
                    ' – (<span onclick="javascript:%1$s(\'%2$s\'%3$s)"><code><span class="smicon red delete" title="%4$s"></span><span class="s smicontxt">%4$s</span></code></span>)',
                    $DeleteKey,
                    (isset($this->Loader->InstanceCache['ListGroups'][$Key]) ? '^' : '') . \addslashes($Key),
                    $ListSection === '' ? '' : ',\'' . $ListSection . '\'',
                    $this->Loader->L10N->getString('field.Delete')
                );
                $Output .= '<span id="' . \addslashes($Key) . 'Container' . $ListSection . '">';
            } else {
                $Delete = '';
            }
            $Output .= '<li>';
            if (\is_string($Value)) {
                if (\substr($Value, 0, 2) === '{"' && \substr($Value, -2) === '"}') {
                    $Try = \json_decode($Value, true);
                    if ($Try !== null) {
                        $Value = $Try;
                    }
                } elseif (
                    \preg_match('~\.ya?ml$~i', $Key) ||
                    (\preg_match('~^(?:Data|\d+)$~', $Key) && \preg_match('~\.ya?ml$~i', $ParentKey))
                ) {
                    $Try = [];
                    if ($this->Loader->YAML->process($Value, $Try) && !empty($Try)) {
                        $Value = $Try;
                    }
                } elseif (\substr($Value, 0, 2) === '["' && \substr($Value, -2) === '"]' && \strpos($Value, '","') !== false) {
                    $Value = \explode('","', \substr($Value, 2, -2));
                }
            }
            if (\is_array($Value)) {
                if ($Depth === 0 || ($Depth === 1 && isset($this->Loader->InstanceCache['ListGroups'][$ParentKey]))) {
                    $SizeField = $this->Loader->L10N->getString('field.size.Total size') ?: 'Size';
                    $Size = isset($Value['Data']) && \is_string($Value['Data']) ? \strlen($Value['Data']) : (
                        isset($Value[0]) && \is_string($Value[0]) ? \strlen($Value[0]) : false
                    );
                    if ($Size !== false) {
                        $this->formatFilesize($Size);
                        $Value[$SizeField] = $Size;
                    }
                }
                $Output .= '<span class="comCat"><code class="s">' . \str_replace(['<', '>'], ['&lt;', '&gt;'], $Key) . '</code></span><span class="fixComCatBtnVert">' . $Delete . '</span><ul class="comSub">';
                $Output .= $this->arrayToClickableList($Value, $DeleteKey, $Depth + 1, $Key, $ListSection) . '</ul>';
            } elseif (\is_scalar($Value)) {
                if ($Key === 'Time' && \preg_match('~^\d+$~', $Value)) {
                    $Key = $this->Loader->L10N->getString('label.Expires');
                    $Value = $this->Loader->timeFormat($Value, $this->Loader->Configuration['core']['time_format']);
                }
                $Class = ($Key === $this->Loader->L10N->getString('field.size.Total size') || $Key === $this->Loader->L10N->getString('label.Expires')) ? 'txtRd' : 's';
                $Text = ($Count === 1 && $Key === 0) ? $Value : $Key . ($Class === 's' ? ' => ' : ' ') . $Value;
                $Output .= '<code class="' . $Class . ' canBreak">' . $this->ltrInRtf(
                    \str_replace(['<', '>'], ['&lt;', '&gt;'], $Text)
                ) . '</code>' . $Delete;
            }
            $Output .= '</li>';
            if ($Depth === 1 && isset($this->Loader->InstanceCache['ListGroups'][$ParentKey])) {
                $Output .= '</span>';
            } elseif ($Depth === 0) {
                $Output .= '<br /></span>';
            }
        }
        if ($Depth === 0) {
            unset($this->Loader->InstanceCache['ListGroups']);
        }
        return $Output;
    }

    /**
     * Attempt to perform some simple formatting for the log data.
     *
     * @param string $In The log data to be formatted.
     * @return void
     */
    private function formatter(string &$In): void
    {
        /** Remove CLI-mode formatting. */
        $In = \preg_replace('~[\x00-\x1f]\[0;\d+m~i', '', $In);

        if (\strpos($In, "<br />\n") === false) {
            $In = '<div class="fW">' . $In . '</div>';
            return;
        }
        if (\strpos($In, "<br />\n<br />\n") !== false) {
            $Data = \array_filter(\explode("<br />\n<br />\n", $In));
            $SeparatorType = 0;
        } elseif (\strpos($In, "\n&gt;") !== false) {
            $Data = \preg_split("~(<br />\n(?!-|&gt;)[^\n]+)\n(?!-|&gt;)~i", $In, -1, \PREG_SPLIT_NO_EMPTY | \PREG_SPLIT_DELIM_CAPTURE);
            $SeparatorType = 1;
        } else {
            $Data = \array_filter(\explode("<br />\n", $In));
            $SeparatorType = 2;
        }
        $In = '';
        if ($SeparatorType === 1) {
            $Blocks = \count($Data);
            for ($Block = 0; $Block < $Blocks; $Block += 2) {
                $Darken = empty($Darken);
                $In .= '<div class="h' . ($Darken ? 'B' : 'W') . ' hFd fW">' . $Data[$Block] . $Data[$Block + 1] . "\n</div>";
            }
            $In = '<div style="filter:saturate(60%)"><span class="s">' . $In . '</span></div>';
            return;
        }
        foreach ($Data as &$Block) {
            $Darken = empty($Darken);
            $Block = '<div class="h' . ($Darken ? 'B' : 'W') . ' hFd fW">' . $Block;
            $Block .= $SeparatorType === 0 ? "<br />\n<br />\n</div>" : "<br />\n</div>";
            if ($SeparatorType === 2) {
                $Block = \preg_replace([
                    '~(a:\d+:)\{~',
                    '~("|\d);\}~',
                    '~:(\d+)~',
                    '~:"([^"]+)"~'
                ], [
                    '\1<span class="txtRd">{</span>',
                    '\1;<span class="txtRd">}</span>',
                    ':<span class="txtGn">\1</span>',
                    ':"<span class="txtBl">\1</span>"'
                ], $Block);
            }
        }
        $In = '<div style="filter:saturate(60%)"><span class="' . (
            $SeparatorType === 2 ? 'txtOe' : 's'
        ) . '">' . \implode('', $Data) . '</span></div>';
    }

    /**
     * Provides stronger support for LTR inside RTL text.
     *
     * @param string $String The string to work with.
     * @return string The string, modified if necessary.
     */
    private function ltrInRtf(string $String = ''): string
    {
        /** If the page isn't RTL, the string should be returned verbatim. */
        if ($this->Loader->L10N->Directionality !== 'rtl') {
            return $String;
        }

        /** Modify the string to better suit RTL directionality and return it. */
        while (true) {
            $NewString = \preg_replace(
                ['~^(.+)( +)-&gt;( +)(.+)$~i', '~^(.+)-&gt;(.+)$~i', '~^(.+)( +)➡( +)(.+)$~i', '~^(.+)➡(.+)$~i', '~^(.+)( +)=&gt;( +)(.+)$~i', '~^(.+)=&gt;(.+)$~i'],
                ['\4\2&lt;-\3\1', '\2&lt;-\1', '\4\2⬅\3\1', '\2⬅\1', '\4\2&lt;=\3\1', '\2&lt;=\1'],
                $String
            );
            if ($NewString === $String) {
                return $NewString;
            }
            $String = $NewString;
        }
    }

    /**
     * Used to generate new salts when necessary, which may be occasionally used by
     * some specific optional peripheral features (note: should not be considered
     * cryptographically secure; especially so for versions of PHP < 7).
     *
     * @return string Salt.
     */
    private function generateSalt(): string
    {
        $Salt = '';
        try {
            $Length = \random_int(self::GENERATE_SALT_MIN_LEN, self::GENERATE_SALT_MAX_LEN);
        } catch (\Exception $e) {
            $Length = \rand(self::GENERATE_SALT_MIN_LEN, self::GENERATE_SALT_MAX_LEN);
        }
        try {
            $Salt = \random_bytes($Length);
        } catch (\Exception $e) {
            $Salt = '';
        }
        if (!\strlen($Salt)) {
            try {
                for ($Index = 0; $Index < $Length; $Index++) {
                    $Salt .= \chr(\random_int(self::GENERATE_SALT_MIN_CHR, self::GENERATE_SALT_MAX_CHR));
                }
            } catch (\Exception $e) {
                $Salt = '';
                for ($Index = 0; $Index < $Length; $Index++) {
                    $Salt .= \chr(\rand(self::GENERATE_SALT_MIN_CHR, self::GENERATE_SALT_MAX_CHR));
                }
            }
        }
        return $Salt;
    }

    /**
     * Replaces labels with corresponding L10N data (if there's any).
     *
     * @param string $Label The actual label.
     * @return void
     */
    private function replaceLabelWithL10n(string &$Label): void
    {
        foreach (['', 'response.', 'label.', 'field.'] as $Prefix) {
            if (($Try = $this->Loader->L10N->getString($Prefix . $Label)) !== '') {
                $Label = $Try;
                return;
            }
        }
    }

    /**
     * Get canonical path (but not checking whether it's real).
     *
     * @param string $Path The path to check.
     * @return string The canonicalised path.
     */
    private function canonical(string $Path): string
    {
        $Path = \str_replace('\\', '/', $Path);
        while (\preg_match('~/[^/]+/\.\./|/\./|/{2,}~', $Path)) {
            $Path = \preg_replace('~/[^/]+/\.\./|/\./|/{2,}~', '/', $Path);
        }
        return $Path;
    }

    /**
     * Fetch an etaggable asset as requested by the client.
     *
     * @param string $Asset The path to the asset.
     * @param callable|null $Callback An optional callback.
     * @return never
     */
    private function eTaggable(string $Asset, ?callable $Callback = null): void
    {
        header_remove('Cache-Control');
        if (!\preg_match('~[^\da-z._]~i', $Asset)) {
            $ThisAsset = $this->getAssetPath($Asset, true);
            if (\strlen($ThisAsset) && \is_readable($ThisAsset) && ($ThisAssetDel = \strrpos($ThisAsset, '.')) !== false) {
                $Success = false;
                $NoSniff = false;
                $Type = \strtolower(\substr($ThisAsset, $ThisAssetDel + 1));
                if ($Type === 'jpeg') {
                    $Type = 'jpg';
                }
                if (\preg_match('/^(?:gif|jpg|png|webp)$/', $Type)) {
                    $MimeType = 'Content-Type: image/' . $Type;
                    $Success = true;
                } elseif ($Type === 'svg') {
                    $MimeType = 'Content-Type: image/svg+xml';
                    $Success = true;
                } elseif ($Type === 'js') {
                    $MimeType = 'Content-Type: text/javascript';
                    $Success = true;
                    $NoSniff = true;
                } elseif ($Type === 'css') {
                    $MimeType = 'Content-Type: text/css';
                    $Success = true;
                    $NoSniff = true;
                }
                if ($Success) {
                    $AssetData = $this->Loader->readFile($ThisAsset);
                    if (\is_callable($Callback)) {
                        $AssetData = $Callback($AssetData);
                    }
                    $OldETag = $_SERVER['HTTP_IF_NONE_MATCH'] ?? '';
                    $NewETag = \hash('sha256', $AssetData) . '-' . \strlen($AssetData);
                    \header('Last-Modified: ' . \gmdate('D, d M Y H:i:s T', \filemtime($ThisAsset)));
                    \header('ETag: "' . $NewETag . '"');
                    \header('Expires: ' . \gmdate('D, d M Y H:i:s T', $this->Loader->Time + 15552000));
                    if (\preg_match('~(?:^|, )(?:"' . $NewETag . '"|' . $NewETag . ')(?:$|, )~', $OldETag)) {
                        \header('HTTP/1.0 304 Not Modified');
                        \header('HTTP/1.1 304 Not Modified');
                        \header('Status: 304 Not Modified');
                        die;
                    }
                    \header($MimeType);
                    if ($NoSniff) {
                        \header('X-Content-Type-Options: nosniff');
                    }
                    echo $AssetData;
                    die;
                }
            }
            \header('HTTP/1.0 404 Not Found');
            \header('HTTP/1.1 404 Not Found');
            \header('Status: 404 Not Found');
            die;
        }
        \header('HTTP/1.0 403 Forbidden');
        \header('HTTP/1.1 403 Forbidden');
        \header('Status: 403 Forbidden');
        die;
    }

    /**
     * Embed assets inside a string.
     *
     * @param string $In The string to embed assets in.
     * @return string
     */
    private function embedAssets(string $In): string
    {
        if (\preg_match_all('~\{Asset:([^{}]+)\}~', $In, $Matches)) {
            $Matches = (isset($Matches[1]) && \is_array($Matches[1])) ? \array_unique($Matches[1]) : [];
            foreach ($Matches as $AssetName) {
                if (($AssetPath = $this->getAssetPath($AssetName, true)) !== '') {
                    if (($Value = $this->Loader->readFile($AssetPath)) !== '') {
                        $In = \str_replace('{Asset:' . $AssetName . '}', $Value, $In);
                    }
                }
            }
        }
        if (\preg_match_all('~\{Base64Encode\}(.+?)\{/Base64Encode\}~s', $In, $Matches)) {
            $Matches = (isset($Matches[1]) && \is_array($Matches[1])) ? \array_unique($Matches[1]) : [];
            foreach ($Matches as $Data) {
                $In = \str_replace('{Base64Encode}' . $Data . '{/Base64Encode}', \base64_encode($Data), $In);
            }
        }
        return $In;
    }

    /**
     * Populate an array of flags by an integer.
     *
     * @param array $Arr The array to map over.
     * @param int $Flags An integer representing the flags.
     * @return array The mapped array.
     */
    private function flagIntToArray(array $Arr = [], int $Flags = 0): array
    {
        $AsBin = \decbin($Flags);
        foreach ($Arr as &$Entry) {
            if ($AsBin === '') {
                $Entry = false;
                continue;
            }
            $Entry = (bool)\substr($AsBin, -1);
            $AsBin = \substr($AsBin, 0, -1);
        }
        return $Arr;
    }

    /**
     * Generate an integer from an array of flags.
     *
     * @param array $Arr The array to generate from.
     * @return int The generated integer.
     */
    private function flagArrayToInt(array $Arr = []): int
    {
        $Flags = '';
        foreach ($Arr as $Entry) {
            $Flags = ($Entry ? '1' : '0') . $Flags;
        }
        return \bindec($Flags);
    }
}
