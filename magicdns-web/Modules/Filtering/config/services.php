<?php

/*
 * Blockable services (policy `blocked_services`): key => label + base domains.
 * Each domain becomes a `deny`/`wildcard` rule, matching the domain and its subdomains (docs/10 §1.3).
 */
return [
    'youtube' => ['name' => 'YouTube', 'domains' => ['youtube.com', 'youtu.be', 'ytimg.com', 'googlevideo.com', 'youtube-nocookie.com', 'youtubei.googleapis.com', 'youtube.googleapis.com']],
    'tiktok' => ['name' => 'TikTok', 'domains' => ['tiktok.com', 'tiktokv.com', 'tiktokcdn.com', 'tiktokcdn-us.com', 'byteoversea.com', 'ibytedtos.com', 'muscdn.com', 'musical.ly']],
    'facebook' => ['name' => 'Facebook', 'domains' => ['facebook.com', 'facebook.net', 'fbcdn.net', 'fb.com', 'fb.me', 'fbsbx.com', 'messenger.com']],
    'instagram' => ['name' => 'Instagram', 'domains' => ['instagram.com', 'cdninstagram.com', 'ig.me', 'instagr.am']],
    'twitter' => ['name' => 'X (Twitter)', 'domains' => ['twitter.com', 'x.com', 'twimg.com', 't.co']],
    'netflix' => ['name' => 'Netflix', 'domains' => ['netflix.com', 'netflix.net', 'nflxvideo.net', 'nflximg.net', 'nflximg.com', 'nflxext.com', 'nflxso.net']],
    'twitch' => ['name' => 'Twitch', 'domains' => ['twitch.tv', 'ttvnw.net', 'jtvnw.net', 'twitchcdn.net', 'twitchsvc.net']],
    'discord' => ['name' => 'Discord', 'domains' => ['discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net', 'discord.media']],
    'whatsapp' => ['name' => 'WhatsApp', 'domains' => ['whatsapp.com', 'whatsapp.net', 'wa.me']],
    'telegram' => ['name' => 'Telegram', 'domains' => ['telegram.org', 'telegram.me', 't.me', 'telesco.pe', 'tdesktop.com']],
    'roblox' => ['name' => 'Roblox', 'domains' => ['roblox.com', 'rbxcdn.com', 'rbx.com', 'robloxlabs.com']],
    'steam' => ['name' => 'Steam', 'domains' => ['steampowered.com', 'steamcommunity.com', 'steamstatic.com', 'steamcontent.com', 'steamusercontent.com', 'steamgames.com']],
    'snapchat' => ['name' => 'Snapchat', 'domains' => ['snapchat.com', 'snap.com', 'snapkit.com', 'sc-cdn.net', 'snapads.com']],
    'reddit' => ['name' => 'Reddit', 'domains' => ['reddit.com', 'redd.it', 'redditmedia.com', 'redditstatic.com']],
    'spotify' => ['name' => 'Spotify', 'domains' => ['spotify.com', 'scdn.co', 'spotifycdn.com', 'spoti.fi']],
];
