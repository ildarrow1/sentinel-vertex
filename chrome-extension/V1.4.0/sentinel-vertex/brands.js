// Marques et services souvent imités.
// mot-clé | domaines officiels | niveau | autres noms affichés dans les pages
// niveau : s = très ciblée, n = normale, w = mot courant (règles allégées) ; h en plus = logiciel souvent auto-hébergé
// (GitLab, Outlook web...) ; g en plus = marque présente sous de nombreuses extensions nationales (amazon.com.be, ebay.com.hk...)
const SPEC = `
paypal|paypal.com,paypal.me,paypal.fr,paypal.com.br,paypalobjects.com,paypal-community.com,paypalcorp.com,paypal-corp.com,paypalinc.com,paypal-status.com,paypal.cn,xoom.com|s
stripe|stripe.com,stripe.network,stripe.dev,stripe.global|n
revolut|revolut.com,revolut.me|n
wise|wise.com|w
klarna|klarna.com,klarnacdn.net,klarnaservices.com|n
lydia|lydia-app.com,lydia.me|w
sumeria|sumeria.eu|n
mastercard|mastercard.com,mastercard.fr,mastercardconnect.com,mastercardservices.com|sg
visa|visa.com,visa.fr|w
americanexpress|americanexpress.com,americanexpress.fr,amex.com,aexp-static.com|sg
westernunion|westernunion.com|sg
paysafecard|paysafecard.com|s
transcash|transcash.fr,transcash-recharge.com|n
creditagricole|credit-agricole.fr,credit-agricole.com,credit-agricole-sa.fr,credit-agricole.it,credit-agricole.pl,credit-agricole.ua,groupecreditagricole.com,groupecreditagricole.jobs,creditagricole.info,ca-consumerfinance.com|sg
bnpparibas|bnpparibas.com,bnpparibas.fr,bnpparibas.net,mabanque.bnpparibas,bnpparibasfortis.be,bnpparibas-pf.com,bnpparibas-pf.fr,bnpparibas-am.com,bnpparibascardif.com,bnpparibas.pl,bnpparibas.it|sg|bnp
hellobank|hellobank.fr,hellobank.be,hellobankpro.fr|n
societegenerale|societegenerale.fr,societegenerale.com,sg.fr,societe-generale.fr,societegenerale.eu,societegenerale.mobi|sg
labanquepostale|labanquepostale.fr,labanquepostale.com,labanquepostale-assurances.fr,labanquepostale-assurancescartes.fr,labanquepostale-gestionprivee.fr|s|banquepostale
caisseepargne|caisse-epargne.fr,caisse-epargne-ile-de-france.fr|s|caissedepargne
caissedepargne|caisse-epargne.fr,caissedepargne-cepac.fr|s
creditmutuel|creditmutuel.fr,creditmutuel.com,creditmutuel-ere.fr,creditmutuel-leasing.fr,creditmutuel-factoring.eu,creditmutuelarkea.fr,creditmutuelalliancefederale.fr,creditmutuel-epargnesalariale.fr,creditmutuel-am.eu,cmb.fr|s
banquepopulaire|banquepopulaire.fr|s
boursorama|boursorama.com,boursobank.com,boursorama-banque.com|s
boursobank|boursobank.com,boursorama.com,boursobank-group.com|s
hsbc|hsbc.com,hsbc.fr,hsbc.co.uk,hsbcnet.com|n
fortuneo|fortuneo.fr,fortuneo.com|n
monabanq|monabanq.com|s
bforbank|bforbank.com|s
lcl|lcl.fr,lcl.com|w
cic|cic.fr,cic-ere.fr,cic-banques.fr|w
n26|n26.com|w
qonto|qonto.com|n
nickel|nickel.eu,compte-nickel.fr|w|comptenickel
cofidis|cofidis.fr,cofidis.com,cofidis.es,cofidis.it,cofidis.be,cofidisforyou.fr|n
cetelem|cetelem.fr,cetelem.com|n
sofinco|sofinco.fr|n
oney|oney.fr,oney.com|n
bankofamerica|bankofamerica.com,bofa.com|s
wellsfargo|wellsfargo.com,wellsfargoadvisors.com,wellsfargojobs.com,wellsfargorewards.com|s
citibank|citibank.com,citi.com,citibankonline.com|sg
capitalone|capitalone.com,capitaloneshopping.com,capitaloneoffers.com,capitalonecareers.com|sg
coinbase|coinbase.com,coinbase-corp.com|s
binance|binance.com,binance.us,binance.vision,binance.info|sg
kraken|kraken.com|n
bybit|bybit.com,bybit.eu,bybitglobal.com|n
kucoin|kucoin.com|n
okx|okx.com|w
metamask|metamask.io,metamask.com|s
trustwallet|trustwallet.com|s
ledger|ledger.com|w|ledgerlive,ledgerwallet
trezor|trezor.io|s
opensea|opensea.io|n
blockchain|blockchain.com|w
impots|impots.gouv.fr|s|impotsgouv,directiongeneraledesfinancespubliques,dgfip
ameli|ameli.fr|s|assurancemaladie,cartevitale
antai|antai.gouv.fr|s|amendesgouv
ants|ants.gouv.fr|w|francetitres,agencenationaledestitressecurises
certificatair|certificat-air.gouv.fr|s|critair
moncompteformation|moncompteformation.gouv.fr|s
franceconnect|franceconnect.gouv.fr|s
servicepublic|service-public.gouv.fr,service-public.fr|s
francetravail|francetravail.fr,francetravail.io,francetravail.org,pole-emploi.fr,pole-emploi.net,pole-emploi-services.fr|s|poleemploi
urssaf|urssaf.fr,urssaf.org|s
caf|caf.fr|w|caissedallocationsfamiliales,allocationsfamiliales
gendarmerie|gendarmerie.interieur.gouv.fr|n|policenationale
laposte|laposte.fr,laposte.net,lapostemobile.fr,lapostegroupe.com,groupelaposte.com,legroupelaposte.fr,laposte.info,laposte-colissimo.fr,laposteimmobilier.fr,fondationlaposte.org|s
colissimo|colissimo.fr,laposte.fr,laposte-colissimo.fr|s
chronopost|chronopost.fr,chronopost.com,chronopost-presse.fr|s
mondialrelay|mondialrelay.fr,mondialrelay.com,mondialrelay.be,mondialrelay.nl|s
colisprive|colisprive.com,colisprive.fr,colisprive.be|s
relaiscolis|relaiscolis.com|s
dhl|dhl.com,dhl.de,dhl.fr|n
dpd|dpd.com,dpd.fr,dpd.de,dpd.co.uk,dpdgroup.com|n
gls|gls-france.com,gls-group.com,gls-group.eu,gls-pakete.de|n
ups|ups.com|w
fedex|fedex.com|sg
aramex|aramex.com|n
usps|usps.com|n
royalmail|royalmail.com|s
bpost|bpost.be,bpost.cloud,bpostgroup.com|n
postnl|postnl.nl,postnl.be,postnl.com|n
evri|evri.com|n
ulys|ulys.com|n
google|google.com,google.fr,google.de,google.co.uk,googleapis.com,gstatic.com,googleusercontent.com,googlevideo.com,goo.gl,g.co,google.dev,google.org,withgoogle.com,googleblog.com,blog.google,googlesource.com,googletagmanager.com,google-analytics.com,googleadservices.com,googlesyndication.com,android.com,chrome.com,chromium.org,youtube.com|sg
gmail|gmail.com,google.com,googlemail.com|s
youtube|youtube.com,youtu.be,youtube-nocookie.com,youtubekids.com,ytimg.com|ng
apple|apple.com,icloud.com,me.com,apple.news,apple.com.cn,cdn-apple.com,mzstatic.com,itunes.com|n|appleid
icloud|icloud.com,apple.com,icloud.com.cn,icloud-content.com|s
microsoft|microsoft.com,live.com,outlook.com,office.com,office365.com,microsoft365.com,microsoftonline.com,cloud.microsoft,windows.com,windows.net,hotmail.com,msn.com,bing.com,skype.com,xbox.com,azure.com,sharepoint.com,onedrive.com,office.net,microsoft.net,live.net,msauth.net,msftauth.net,visualstudio.com,microsoftstore.com,microsoftpersonalcontent.com,microsoftrewards.com,microsoftcasualgames.com,microsoft.us,microsoftonline.us,microsoft.ai,microsoft.design|shg|microsoft365,windowsdefender
outlook|outlook.com,outlook.fr,office.com,live.com,microsoft.com,office365.com,cloud.microsoft|nh
office365|office365.com,office.com,microsoft.com,microsoftonline.com|sh
onedrive|onedrive.com,live.com,microsoft.com,sharepoint.com|s
sharepoint|sharepoint.com,microsoft.com|sh
hotmail|hotmail.com,hotmail.fr,live.com,outlook.com|s
linkedin|linkedin.com,licdn.com,lnkd.in,linkedin.cn|sg
github|github.com,github.io,githubusercontent.com,githubassets.com,github.blog,github.dev,githubstatus.com,githubuniverse.com,github.careers,ghcr.io,github.co.jp|sh
gitlab|gitlab.com,gitlab.io|nh
dropbox|dropbox.com,dropboxusercontent.com,dropbox.jobs|s
adobe|adobe.com,adobe.io,adobesign.com,adobeconnect.com,adobe-campaign.com,typekit.com,behance.net|n
docusign|docusign.com,docusign.net,docusign.fr|s
wetransfer|wetransfer.com,we.tl|s
slack|slack.com,slack-edge.com,slack.dev,slack-status.com|n
zoom|zoom.us,zoom.com|w
notion|notion.so,notion.com,notion.site|w
cloudflare|cloudflare.com,cloudflarestatus.com,cloudflareaccess.com,cloudflareclient.com|s
ovhcloud|ovhcloud.com,ovh.com,ovh.net,status-ovhcloud.com|s
ovh|ovh.com,ovh.net,ovhcloud.com,ovh.ie|n
ionos|ionos.fr,ionos.com,ionos.de,ionos.es,ionos.co.uk,ionos.it|n
hostinger|hostinger.com,hostinger.fr,hostinger.io|n
godaddy|godaddy.com|s
namecheap|namecheap.com|s
facebook|facebook.com,fb.com,messenger.com,fbcdn.net,fb.me,facebook.net,facebookmail.com,facebookblueprint.com,meta.com,fbsbx.com|s
instagram|instagram.com,cdninstagram.com,ig.me|s
whatsapp|whatsapp.com,whatsapp.net,wa.me,whatsappbusiness.com|s
twitter|twitter.com,x.com,t.co,twimg.com|s
tiktok|tiktok.com,tiktokcdn.com,tiktokv.com,tiktokshop.com,tiktoklinksafety.com,tiktoklinksafety.eu,tiktok-row.net,tiktokacademy.com|s
snapchat|snapchat.com,snap.com|s
telegram|telegram.org,t.me,telegram.me,telegram.dog,telegra.ph|s
discord|discord.com,discord.gg,discordapp.com,discordapp.net,discordstatus.com,discord.gift,discord.new|s
signal|signal.org|w
reddit|reddit.com,redd.it,redditinc.com,reddithelp.com,redditstatic.com,redditmedia.com,redditstatus.com|n
pinterest|pinterest.com,pinterest.fr,pin.it,pinimg.com|n
twitch|twitch.tv,twitch.com,twitchcon.com|n
yahoo|yahoo.com,yahoo.fr,yahoo.co.jp,yahooinc.com,yimg.com|n
proton|proton.me,protonmail.com,protonvpn.com,proton.com|w|protonmail
openai|openai.com,chatgpt.com,oaistatic.com,oaiusercontent.com|s
chatgpt|chatgpt.com,openai.com|s
amazon|amazon.com,amazon.fr,amazon.de,amazon.co.uk,amazon.es,amazon.it,amazon.ca,amazon.nl,amazon.com.be,amazon.pl,amazon.se,amazon.ie,amazon.co.jp,amazon.com.au,amazon.com.br,amazon.com.mx,amazon.com.tr,amazon.in,amazon.ae,amazon.sa,amazon.eg,amazon.sg,amazon.co.za,amazon.jobs,amazon.work,amazon.dev,amazonaws.com,amzn.to,amzn.eu,amazonlogistics.eu,media-amazon.com,ssl-images-amazon.com,awsstatic.com,primevideo.com|sg
ebay|ebay.com,ebay.fr,ebay.de,ebay.it,ebay.es,ebay.be,ebay.co.uk,ebay.ch,ebay.at,ebay.nl,ebay.ie,ebay.ca,ebay.com.au,ebay.pl,ebayinc.com,ebayimg.com,ebaystatic.com,ebay.us|sg
aliexpress|aliexpress.com,aliexpress.us,aliexpress.ru,alicdn.com|sg
alibaba|alibaba.com,alibabacloud.com,alibaba-inc.com,alibabagroup.com|n
shein|shein.com,shein.fr,shein.co.uk,shein.com.mx,sheingroup.com|n
temu|temu.com|n
vinted|vinted.fr,vinted.com,vinted.de,vinted.es,vinted.it,vinted.be,vinted.nl,vinted.pl,vinted.pt,vinted.lu,vinted.co.uk,vinted.at,vinted.cz,vinted.lt,vinted.ro,vinted.hu,vinted.net,vintedgo.com|sg
leboncoin|leboncoin.fr,leboncoin.info,leboncoin.auto,leboncoinsolutionspro.fr,leboncoincorporate.com,leboncoinpublicite.fr|s
cdiscount|cdiscount.com,mail-cdiscount.com,newsletter-cdiscount.com,cdiscountadvertising.com,cdscdn.com|s
fnac|fnac.com,fnac.be,fnac.ch,fnac.es,fnac.pt,fnacspectacles.com,fnacpro.com,fnacdarty.com,passfnacdarty.com,fnac-static.com|n
darty|darty.com,fnacdarty.com,passfnacdarty.com,darty-dom.com,dartyserenite.com,dartyassurance.com|n
boulanger|boulanger.com|w
carrefour|carrefour.fr,carrefour.com,carrefour-banque.fr,carrefour.es,carrefour.it,carrefour.be,carrefour.eu|n
auchan|auchan.fr,auchan.com,voyages-auchan.com,auchantelecom.fr,auchan-recrute.fr|n
decathlon|decathlon.fr,decathlon.com,decathlon.net,decathlonpro.fr,decathlon-outdoor.com,decathlontravel.com|n
leroymerlin|leroymerlin.fr,leroymerlin.com|n
ikea|ikea.com|n
castorama|castorama.fr|n
laredoute|laredoute.fr,laredoute.com|n
veepee|veepee.fr,veepee.com|n
showroomprive|showroomprive.com,showroomprivegroup.com|n
sephora|sephora.fr,sephora.com|n
zalando|zalando.fr,zalando.com,zalando-prive.fr,zalando.de,zalando.be|n
etsy|etsy.com|n
shopify|shopify.com,shopify.dev,shopify.io,shopifyapps.com|n
walmart|walmart.com,walmart.ca,walmart.com.mx,wal-mart.com|n
netflix|netflix.com,nflxvideo.net,nflxext.com,nflximg.net,nflximg.com,nflxso.net,netflix.net,netflix.shop,netflixstudios.com,netflixtechblog.com|s
spotify|spotify.com,spotify.net,scdn.co,byspotify.com|s
disneyplus|disneyplus.com,disney.com|s
primevideo|primevideo.com,amazon.com|n
canalplus|canalplus.com,canal-plus.com,canalplus-internet.com|n
deezer|deezer.com|n
orange|orange.fr,orange.com,sosh.fr,orange-business.com|w
sosh|sosh.fr,orange.fr|n
sfr|sfr.fr,sfr.com,red-by-sfr.fr,sfr-discover.fr,sfr.re|n
bouyguestelecom|bouyguestelecom.fr,bouyguestelecom-pro.fr,bouyguestelecom-entreprises.fr,bouygues.com,bouyguesbox.fr|s
free|free.fr|w|freemobile,freebox
edf|edf.fr,edf.com,edf-oa.fr,izi-by-edf.fr,partenaire-edf.fr,prime-energie-edf.fr,contactclient-edf.fr,relation-client-edf.fr|n
engie|engie.fr,engie.com,engie.be,engie-solutions.com|n
totalenergies|totalenergies.fr,totalenergies.com,wash-totalenergies.fr,proxi-totalenergies.fr|sg
veolia|veolia.fr,veolia.com|n
doctolib|doctolib.fr,doctolib.com,doctolib.de,doctolib.it|s
maif|maif.fr|n
macif|macif.fr,macifvie.fr,macifavantages.fr|n
matmut|matmut.fr|n
airbnb|airbnb.com,airbnb.fr|sg
booking|booking.com|w|bookingcom
blablacar|blablacar.fr,blablacar.com|n
trainline|thetrainline.com,trainline.fr,trainline.eu|n
uber|uber.com,ubereats.com|n
sncf|sncf.com,sncf-connect.com,oui.sncf|n
sncfconnect|sncf-connect.com|s
airfrance|airfrance.fr,airfrance.com|sg
ryanair|ryanair.com|s
easyjet|easyjet.com|sg
ticketmaster|ticketmaster.fr,ticketmaster.com|n
steampowered|steampowered.com,steamcommunity.com,steamstatic.com|s
steamcommunity|steamcommunity.com,steampowered.com|s
epicgames|epicgames.com,fortnite.com,unrealengine.com|s
roblox|roblox.com,rbxcdn.com|s
riotgames|riotgames.com,leagueoflegends.com,playvalorant.com|s
ubisoft|ubisoft.com,ubi.com|n
blizzard|blizzard.com,battle.net|n
playstation|playstation.com|sg
nintendo|nintendo.com,nintendo.fr,nintendo.net|n
minecraft|minecraft.net,mojang.com|n
norton|norton.com|n
mcafee|mcafee.com|s
kaspersky|kaspersky.com,kaspersky.fr|sg
bitdefender|bitdefender.com,bitdefender.fr|sg
avast|avast.com|n
malwarebytes|malwarebytes.com|n
lastpass|lastpass.com|s
bitwarden|bitwarden.com,bitwarden.eu|sh
dashlane|dashlane.com|s
1password|1password.com,1password.eu,1password.ca|s
nordvpn|nordvpn.com,nordaccount.com|s
`;

export const BRANDS = SPEC.trim().split("\n").map((l) => {
  const [k, d, f, a] = l.split("|");
  return { k, domains: d.split(","), s: f[0] === "s" ? 2 : f[0] === "n" ? 1 : 0, selfHost: f.includes("h"), global: f.includes("g"), alias: a ? a.split(",") : [] };
});
export const BRAND_DOMAINS = new Set(BRANDS.flatMap((b) => b.domains));

// Logiciels dont les faux sites de téléchargement sont courants : motif du nom de fichier -> domaines d'où ils viennent normalement
const SOFT = `
Google Chrome|chrome(?!book|cast)|google.com,gvt1.com,googleapis.com
Firefox|firefox|mozilla.org,mozilla.net,mozilla.com
Thunderbird|thunderbird|mozilla.org,mozilla.net,thunderbird.net
Microsoft Edge|microsoftedge|microsoft.com
Opera|operasetup|opera.com
Brave|bravebrowser|brave.com,github.com
Tor Browser|tor-?browser|torproject.org
Microsoft Teams|(ms|microsoft)-?_?teams|teams_?(setup|installer|windows)|microsoft.com,office.net,office.com,cloud.microsoft
Zoom|zoom_?(installer|setup|workplace|install)|zoom_x|zoom.us,zoom.com
Slack|slacksetup|slack-|slack.com,slack-edge.com,slackb.com
Discord|discordsetup|discord.com,discordapp.net,discordapp.com
Telegram|tsetup|telegram(-?desktop|setup)|telegram.org,github.com
WhatsApp|whatsapp|whatsapp.com,whatsapp.net,microsoft.com
Signal|signal-desktop|signal.org
AnyDesk|anydesk|anydesk.com
TeamViewer|teamviewer|teamviewer.com
RustDesk|rustdesk|rustdesk.com,github.com
KeePass|keepass|keepass.info,sourceforge.net,keepassxc.org,github.com
Bitwarden|bitwarden|bitwarden.com,github.com
1Password|1password|1password.com
7-Zip|7z\\d{3,4}|7-?zip|7-zip.org,sourceforge.net,github.com
WinRAR|winrar|win-?rar|win-rar.com,rarlab.com,winrar.fr,winrar.de
VLC|vlc-|vlc_|videolan.org
OBS Studio|obs-?studio|obsproject.com,github.com
Notepad++|npp\\.|notepad(\\+\\+|plusplus)|notepad-plus-plus.org,github.com
PuTTY|putty|greenend.org.uk,tartarus.org,putty.software
WinSCP|winscp|winscp.net,sourceforge.net
FileZilla|filezilla|filezilla-project.org
Wireshark|wireshark|wireshark.org
Nmap|nmap-|zenmap|nmap.org
Python|python-\\d|python.org
Node.js|node-v\\d|nodejs.org
Git|git-\\d+\\.\\d+.*bit|git-scm.com,github.com
Visual Studio Code|vscode|visualstudio.com,microsoft.com
Docker Desktop|docker(%20|[ _-])?desktop|docker.com
VirtualBox|virtualbox|virtualbox.org,oracle.com
VMware|vmware|vmware.com,broadcom.com
Steam|steamsetup|steampowered.com,steamstatic.com,akamaihd.net,steamcontent.com
Epic Games|epic(games)?installer|epicgames.com
Malwarebytes|mbsetup|malwarebytes|malwarebytes.com,mbamupdates.com
CCleaner|ccsetup|ccleaner|ccleaner.com,avcdn.net
LibreOffice|libreoffice|libreoffice.org,documentfoundation.org
GIMP|gimp-\\d|gimp.org
Audacity|audacity|audacityteam.org,github.com,mu.se
Spotify|spotify(setup|fullsetup)|spotify.com,scdn.co
Adobe Reader|acrordr|reader_[a-z]{2}_|acrobat|adobe.com
Ledger Live|ledger-?live|ledger.com
Trezor Suite|trezor-?suite|trezor.io,github.com
Proton VPN|protonvpn|protonvpn.com,proton.me,github.com
NordVPN|nordvpn|nordvpn.com,nordcdn.com
OpenVPN|openvpn|openvpn.net
WireGuard|wireguard|wireguard.com
Java|(jre|jdk)-?\\d|java.com,oracle.com,adoptium.net,github.com,amazonaws.com
qBittorrent|qbittorrent|qbittorrent.org,sourceforge.net,fosshub.com,github.com
Rufus|rufus-|rufus.ie,github.com
balenaEtcher|balena-?etcher|balena.io,github.com,etcher.io
CPU-Z|cpu-?z|cpuid.com
ChatGPT|chatgpt|openai.com,chatgpt.com,oaistatic.com,microsoft.com
Flash Player|flash-?player|adobe.com
`;
export const SOFTWARE = SOFT.trim().split("\n").map((l) => {
  const parts = l.split("|"), name = parts.shift(), domains = parts.pop().split(",");
  return { name, re: new RegExp("(?:^|[^a-z])(?:" + parts.join("|") + ")", "i"), domains };
});
