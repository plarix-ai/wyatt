//! Which site a key belongs to, by the name of the variable or the start of
//! the key.
//!
//! A site is in the list only if nobody else can read what is sent to it. So
//! `*.supabase.co` is missing: anyone can have a project there. Such a key gets
//! its site from the URL next to it in the same file.

pub struct Site {
    pub name: &'static str,
    /// Words of the variable's name, such as `OPENAI` in `MY_OPENAI_KEY`.
    words: &'static [&'static str],
    /// How the key itself starts.
    starts: &'static [&'static str],
    pub hosts: &'static [&'static str],
    /// The site takes the key in the body of a request, not only in a header or
    /// the URL. Off where a body can come back out: a key pasted into a prompt
    /// or a gist would.
    pub body: bool,
}

impl Site {
    /// Whether the key itself says that it is from here.
    pub fn issued(&self, value: &str) -> bool {
        self.starts.iter().any(|p| value.starts_with(p))
    }
}

const fn site(
    name: &'static str,
    words: &'static [&'static str],
    starts: &'static [&'static str],
    hosts: &'static [&'static str],
) -> Site {
    Site { name, words, starts, hosts, body: false }
}

const fn in_body(s: Site) -> Site {
    Site { body: true, ..s }
}

/// The first match wins, so the more exact names come first.
const SITES: &[Site] = &[
    in_body(site(
        "Google sign-in",
        &["GOOGLE_CLIENT_SECRET", "GOOGLE_SECRET", "AUTH_GOOGLE_SECRET", "GOOGLE_OAUTH"],
        &["GOCSPX-"],
        &["oauth2.googleapis.com", "accounts.google.com", "www.googleapis.com"],
    )),
    in_body(site(
        "GitHub sign-in",
        &["GITHUB_CLIENT_SECRET", "GITHUB_SECRET", "AUTH_GITHUB_SECRET", "GH_CLIENT_SECRET", "GITHUB_OAUTH"],
        &[],
        &["github.com"],
    )),
    in_body(site(
        "Discord sign-in",
        &["DISCORD_CLIENT_SECRET", "AUTH_DISCORD_SECRET", "DISCORD_SECRET"],
        &[],
        &["discord.com"],
    )),
    in_body(site("Slack sign-in", &["SLACK_CLIENT_SECRET"], &[], &["slack.com"])),
    in_body(site(
        "Microsoft sign-in",
        &["MICROSOFT", "AZURE_AD", "AZURE_CLIENT_SECRET", "ENTRA"],
        &[],
        &["login.microsoftonline.com"],
    )),
    in_body(site("Turnstile", &["TURNSTILE"], &[], &["challenges.cloudflare.com"])),
    in_body(site("reCAPTCHA", &["RECAPTCHA"], &[], &["www.google.com", "www.recaptcha.net"])),
    in_body(site("Zoom", &["ZOOM"], &[], &["zoom.us", "api.zoom.us"])),
    site("OpenRouter", &["OPENROUTER", "OPEN_ROUTER"], &["sk-or-"], &["openrouter.ai"]),
    site("Anthropic", &["ANTHROPIC", "CLAUDE"], &["sk-ant-"], &["api.anthropic.com"]),
    site("OpenAI", &["OPENAI", "OPEN_AI"], &["sk-proj-", "sk-svcacct-"], &["api.openai.com", "*.api.openai.com"]),
    site(
        "Stripe",
        &["STRIPE"],
        &["sk_test_", "sk_live_", "rk_test_", "rk_live_"],
        &["api.stripe.com", "files.stripe.com", "connect.stripe.com", "meter-events.stripe.com"],
    ),
    site(
        "GitHub",
        &["GITHUB", "GH"],
        &["ghp_", "gho_", "ghu_", "ghs_", "github_pat_"],
        &["api.github.com", "github.com", "uploads.github.com", "models.github.ai", "npm.pkg.github.com", "ghcr.io"],
    ),
    site("GitLab", &["GITLAB"], &["glpat-"], &["gitlab.com"]),
    site(
        "Google",
        &["GEMINI", "GOOGLE_API", "GOOGLE_GENERATIVE_AI", "GOOGLE_AI", "GOOGLE_MAPS", "YOUTUBE", "FIREBASE_API"],
        &["AIza"],
        &["*.googleapis.com"],
    ),
    site("Vercel Blob", &["BLOB_READ_WRITE"], &["vercel_blob_rw_"], &["blob.vercel-storage.com", "vercel.com"]),
    site("Vercel", &["VERCEL"], &[], &["api.vercel.com", "ai-gateway.vercel.sh"]),
    site("Vercel AI Gateway", &["AI_GATEWAY"], &[], &["ai-gateway.vercel.sh"]),
    site("Groq", &["GROQ"], &["gsk_"], &["api.groq.com"]),
    site("Mistral", &["MISTRAL", "CODESTRAL"], &[], &["api.mistral.ai", "codestral.mistral.ai"]),
    site("DeepSeek", &["DEEPSEEK"], &[], &["api.deepseek.com"]),
    site("Cohere", &["COHERE", "CO_API"], &[], &["api.cohere.com", "api.cohere.ai"]),
    site("Together", &["TOGETHER", "TOGETHERAI"], &[], &["api.together.xyz", "api.together.ai"]),
    site("xAI", &["XAI", "GROK"], &["xai-"], &["api.x.ai"]),
    site(
        "Hugging Face",
        &["HUGGINGFACE", "HUGGING_FACE", "HUGGINGFACEHUB", "HF"],
        &["hf_"],
        &["huggingface.co", "router.huggingface.co", "api-inference.huggingface.co"],
    ),
    site("Replicate", &["REPLICATE"], &["r8_"], &["api.replicate.com"]),
    site("Perplexity", &["PERPLEXITY", "PPLX"], &["pplx-"], &["api.perplexity.ai"]),
    site("Fireworks", &["FIREWORKS"], &[], &["api.fireworks.ai"]),
    site("Cerebras", &["CEREBRAS"], &["csk-"], &["api.cerebras.ai"]),
    site("NVIDIA", &["NVIDIA"], &["nvapi-"], &["integrate.api.nvidia.com", "ai.api.nvidia.com"]),
    site("Moonshot", &["MOONSHOT", "KIMI"], &[], &["api.moonshot.ai", "api.moonshot.cn"]),
    site("DashScope", &["DASHSCOPE", "QWEN"], &[], &["dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com"]),
    site("SiliconFlow", &["SILICONFLOW"], &[], &["api.siliconflow.cn", "api.siliconflow.com"]),
    site("DeepInfra", &["DEEPINFRA"], &[], &["api.deepinfra.com"]),
    site("MiniMax", &["MINIMAX"], &[], &["api.minimax.io", "api.minimaxi.com"]),
    site("Z.ai", &["ZAI", "ZHIPU", "ZHIPUAI", "GLM"], &[], &["api.z.ai", "open.bigmodel.cn"]),
    site("Novita", &["NOVITA"], &[], &["api.novita.ai"]),
    site("Volcengine", &["ARK", "DOUBAO", "VOLCENGINE"], &[], &["ark.cn-beijing.volces.com"]),
    site("Voyage", &["VOYAGE", "VOYAGEAI"], &["pa-"], &["api.voyageai.com"]),
    site("Jina", &["JINA"], &["jina_"], &["api.jina.ai", "r.jina.ai", "s.jina.ai"]),
    site("ElevenLabs", &["ELEVENLABS", "ELEVEN_LABS", "ELEVEN", "XI_API"], &[], &["api.elevenlabs.io"]),
    site("Deepgram", &["DEEPGRAM"], &[], &["api.deepgram.com"]),
    site("AssemblyAI", &["ASSEMBLYAI", "ASSEMBLY_AI"], &[], &["api.assemblyai.com"]),
    site("fal", &["FAL"], &[], &["fal.run", "queue.fal.run", "rest.fal.ai", "rest.alpha.fal.ai"]),
    site("Stability", &["STABILITY"], &[], &["api.stability.ai"]),
    in_body(site("Tavily", &["TAVILY"], &["tvly-"], &["api.tavily.com"])),
    site("Serper", &["SERPER"], &[], &["google.serper.dev", "scrape.serper.dev"]),
    site("SerpApi", &["SERPAPI", "SERP_API"], &[], &["serpapi.com"]),
    site("Exa", &["EXA"], &[], &["api.exa.ai"]),
    site("Firecrawl", &["FIRECRAWL"], &["fc-"], &["api.firecrawl.dev"]),
    site("Brave Search", &["BRAVE", "BRAVE_SEARCH"], &[], &["api.search.brave.com"]),
    site("Browserbase", &["BROWSERBASE"], &["bb_live_"], &["api.browserbase.com", "connect.browserbase.com"]),
    site("Composio", &["COMPOSIO"], &[], &["backend.composio.dev"]),
    site("E2B", &["E2B"], &["e2b_"], &["api.e2b.dev", "api.e2b.app"]),
    site(
        "LangSmith",
        &["LANGSMITH", "LANGCHAIN"],
        &["lsv2_"],
        &["api.smith.langchain.com", "eu.api.smith.langchain.com"],
    ),
    site(
        "Langfuse",
        &["LANGFUSE"],
        &["sk-lf-"],
        &["cloud.langfuse.com", "us.cloud.langfuse.com", "hipaa.cloud.langfuse.com"],
    ),
    site("Helicone", &["HELICONE"], &[], &["api.helicone.ai", "oai.helicone.ai", "ai-gateway.helicone.ai"]),
    site("Resend", &["RESEND"], &["re_"], &["api.resend.com"]),
    site("SendGrid", &["SENDGRID"], &["SG."], &["api.sendgrid.com", "api.eu.sendgrid.com"]),
    site("Postmark", &["POSTMARK"], &[], &["api.postmarkapp.com"]),
    site("Mailgun", &["MAILGUN"], &[], &["api.mailgun.net", "api.eu.mailgun.net"]),
    site("Mailchimp", &["MAILCHIMP"], &[], &["*.api.mailchimp.com"]),
    site("Brevo", &["BREVO", "SENDINBLUE"], &["xkeysib-"], &["api.brevo.com", "api.sendinblue.com"]),
    site("Loops", &["LOOPS"], &[], &["app.loops.so"]),
    site("Plunk", &["PLUNK"], &[], &["api.useplunk.com", "next-api.useplunk.com"]),
    site("Sentry", &["SENTRY"], &["sntrys_", "sntryu_"], &["sentry.io", "*.sentry.io"]),
    site(
        "PostHog",
        &["POSTHOG"],
        &["phx_"],
        &["us.posthog.com", "eu.posthog.com", "app.posthog.com", "us.i.posthog.com", "eu.i.posthog.com"],
    ),
    site("Slack", &["SLACK"], &["xoxb-", "xoxp-", "xapp-"], &["slack.com", "www.slack.com", "files.slack.com"]),
    site("Discord", &["DISCORD"], &[], &["discord.com"]),
    site("Telegram", &["TELEGRAM", "TG_BOT", "TG"], &[], &["api.telegram.org"]),
    site("Twilio", &["TWILIO"], &[], &["*.twilio.com"]),
    site("Notion", &["NOTION"], &["ntn_"], &["api.notion.com"]),
    site("Linear", &["LINEAR"], &["lin_api_"], &["api.linear.app"]),
    site("Airtable", &["AIRTABLE"], &[], &["api.airtable.com"]),
    site("HubSpot", &["HUBSPOT"], &["pat-"], &["api.hubapi.com"]),
    site("Intercom", &["INTERCOM"], &[], &["api.intercom.io"]),
    site("Clerk", &["CLERK"], &["sk_test_", "sk_live_"], &["api.clerk.com", "api.clerk.dev"]),
    site("Paystack", &["PAYSTACK"], &["sk_test_", "sk_live_"], &["api.paystack.co"]),
    site("WorkOS", &["WORKOS"], &[], &["api.workos.com"]),
    site("Cloudflare", &["CLOUDFLARE", "CF"], &[], &["api.cloudflare.com"]),
    site("DigitalOcean", &["DIGITALOCEAN"], &["dop_v1_"], &["api.digitalocean.com"]),
    site("Fly.io", &["FLY"], &[], &["api.fly.io", "api.machines.dev"]),
    site("Neon", &["NEON_API"], &["napi_"], &["console.neon.tech"]),
    site("Supabase", &["SUPABASE_ACCESS"], &["sbp_"], &["api.supabase.com"]),
    site("npm", &["NPM"], &["npm_"], &["registry.npmjs.org"]),
    site("Pinecone", &["PINECONE"], &["pcsk_"], &["api.pinecone.io", "*.pinecone.io"]),
    site("UploadThing", &["UPLOADTHING"], &[], &["api.uploadthing.com", "*.ingest.uploadthing.com"]),
    site("Liveblocks", &["LIVEBLOCKS"], &[], &["api.liveblocks.io"]),
    site("Trigger.dev", &["TRIGGER"], &["tr_dev_", "tr_prod_"], &["api.trigger.dev"]),
    site("Inngest", &["INNGEST_EVENT"], &[], &["inn.gs"]),
    site("Knock", &["KNOCK"], &[], &["api.knock.app"]),
    site("Novu", &["NOVU"], &[], &["api.novu.co", "eu.api.novu.co"]),
    site("Lemon Squeezy", &["LEMONSQUEEZY", "LEMON_SQUEEZY"], &[], &["api.lemonsqueezy.com"]),
    site("Polar", &["POLAR"], &["polar_oat_"], &["api.polar.sh", "sandbox-api.polar.sh"]),
    site("Paddle", &["PADDLE"], &["pdl_"], &["api.paddle.com", "sandbox-api.paddle.com"]),
    site("PayPal", &["PAYPAL"], &[], &["api-m.paypal.com", "api-m.sandbox.paypal.com", "api.sandbox.paypal.com"]),
    site("Razorpay", &["RAZORPAY"], &["rzp_"], &["api.razorpay.com"]),
    site("Square", &["SQUARE"], &["EAAA"], &["connect.squareup.com", "connect.squareupsandbox.com"]),
    in_body(site("Plaid", &["PLAID"], &[], &["sandbox.plaid.com", "development.plaid.com", "production.plaid.com"])),
    site("Mapbox", &["MAPBOX"], &["sk.eyJ"], &["api.mapbox.com"]),
    site("OpenWeather", &["OPENWEATHER", "OPENWEATHERMAP", "OPEN_WEATHER"], &[], &["api.openweathermap.org"]),
    site("NewsAPI", &["NEWSAPI", "NEWS_API"], &[], &["newsapi.org"]),
    site("TMDB", &["TMDB"], &[], &["api.themoviedb.org"]),
    site("Unsplash", &["UNSPLASH"], &[], &["api.unsplash.com"]),
    site("Pexels", &["PEXELS"], &[], &["api.pexels.com"]),
    in_body(site("Spotify", &["SPOTIFY"], &[], &["accounts.spotify.com", "api.spotify.com"])),
    site("Facebook", &["FACEBOOK", "META", "WHATSAPP", "INSTAGRAM"], &[], &["graph.facebook.com"]),
    in_body(site("LinkedIn", &["LINKEDIN"], &[], &["www.linkedin.com", "api.linkedin.com"])),
    site("Reddit", &["REDDIT"], &[], &["www.reddit.com", "oauth.reddit.com"]),
    site("Alchemy", &["ALCHEMY"], &[], &["*.g.alchemy.com"]),
    site("Infura", &["INFURA"], &[], &["*.infura.io"]),
    site("Etherscan", &["ETHERSCAN"], &[], &["api.etherscan.io"]),
    site("Twitter", &["TWITTER_BEARER", "X_BEARER"], &[], &["api.twitter.com", "api.x.com"]),
    site("LINE", &["LINE"], &[], &["api.line.me", "api-data.line.me"]),
    site("Contentful", &["CONTENTFUL"], &[], &["cdn.contentful.com", "preview.contentful.com", "api.contentful.com"]),
    site("Dub", &["DUB"], &["dub_"], &["api.dub.co"]),
    site("Datadog", &["DATADOG", "DD_API", "DD_APP"], &[], &["api.datadoghq.com", "api.datadoghq.eu"]),
];

/// Whether `name` holds `words` as whole words: `GH` is in `GH_TOKEN` and not
/// in `HIGH_SCORE`.
pub(crate) fn has_words(name: &str, words: &str) -> bool {
    format!("_{name}_").contains(&format!("_{words}_"))
}

/// The site for a key, by its own start first: that cannot be misnamed. Some
/// companies share a start, and then the name decides between them.
pub fn find(name: &str, value: &str) -> Option<&'static Site> {
    let name = name.to_ascii_uppercase().replace(['-', '.'], "_");
    let start = |s: &&Site| s.issued(value);
    let named = |s: &&Site| s.words.iter().any(|w| has_words(&name, w));
    let both = SITES.iter().find(|s| start(s) && named(s));
    both.or_else(|| SITES.iter().find(start)).or_else(|| SITES.iter().find(named))
}

/// Whether `host` is `pattern`, or below it if the pattern starts with `*.`.
pub fn matches(pattern: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.');
    match pattern.strip_prefix("*.") {
        Some(base) => {
            let below = host.len().checked_sub(base.len() + 1);
            below.is_some_and(|n| n > 0 && host.as_bytes()[n] == b'.' && host[n + 1..].eq_ignore_ascii_case(base))
        }
        None => pattern.eq_ignore_ascii_case(host),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str, value: &str) -> &'static str {
        find(name, value).map_or("", |s| s.name)
    }

    #[test]
    fn by_start_then_by_whole_words() {
        assert_eq!(named("KEY", "sk_test_123"), "Stripe");
        assert_eq!(named("CLERK_SECRET_KEY", "sk_test_123"), "Clerk");
        assert_eq!(named("OPENAI_API_KEY", "sk-ant-123"), "Anthropic");
        assert_eq!(named("NUXT_OPENAI_API_KEY", "sk-123"), "OpenAI");
        assert_eq!(named("GITHUB_CLIENT_SECRET", "abc"), "GitHub sign-in");
        assert_eq!(named("HIGH_SCORE", "1"), "");
        assert_eq!(named("ACME_TOKEN", "abc"), "");
    }

    #[test]
    fn hosts_match_whole_labels() {
        assert!(matches("api.stripe.com", "API.stripe.com."));
        assert!(matches("*.twilio.com", "api.twilio.com") && matches("*.twilio.com", "a.b.twilio.com"));
        for host in ["twilio.com", "eviltwilio.com", ".twilio.com", "api.twilio.com.evil.com"] {
            assert!(!matches("*.twilio.com", host), "{host}");
        }
        assert!(!matches("api.stripe.com", "xapi.stripe.com"));
    }

    #[test]
    fn hosts_are_lower_case_names() {
        for s in SITES {
            for h in s.hosts {
                let name = h.strip_prefix("*.").unwrap_or(h);
                let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-".contains(c);
                assert!(name.contains('.') && name.chars().all(ok), "{h}");
            }
        }
    }
}
