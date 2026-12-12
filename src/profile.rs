use anyhow::{ensure, Context, Result};
use mlua::{Lua, Table};
use ring::digest::{digest, SHA256};
use serde_json::Value;

pub const COUNT: usize = 30;
const SCRIPTS: [&str; COUNT] = [
    include_str!("../profiles/00.lua"),
    include_str!("../profiles/01.lua"),
    include_str!("../profiles/02.lua"),
    include_str!("../profiles/03.lua"),
    include_str!("../profiles/04.lua"),
    include_str!("../profiles/05.lua"),
    include_str!("../profiles/06.lua"),
    include_str!("../profiles/07.lua"),
    include_str!("../profiles/08.lua"),
    include_str!("../profiles/09.lua"),
    include_str!("../profiles/10.lua"),
    include_str!("../profiles/11.lua"),
    include_str!("../profiles/12.lua"),
    include_str!("../profiles/13.lua"),
    include_str!("../profiles/14.lua"),
    include_str!("../profiles/15.lua"),
    include_str!("../profiles/16.lua"),
    include_str!("../profiles/17.lua"),
    include_str!("../profiles/18.lua"),
    include_str!("../profiles/19.lua"),
    include_str!("../profiles/20.lua"),
    include_str!("../profiles/21.lua"),
    include_str!("../profiles/22.lua"),
    include_str!("../profiles/23.lua"),
    include_str!("../profiles/24.lua"),
    include_str!("../profiles/25.lua"),
    include_str!("../profiles/26.lua"),
    include_str!("../profiles/27.lua"),
    include_str!("../profiles/28.lua"),
    include_str!("../profiles/29.lua"),
];

#[derive(Clone, Debug)]
pub struct Profile {
    pub name: String,
    pub https: bool,
    pub path: String,
    pub content_type: String,
    pub magic: [u8; 4],
    pub block_size: usize,
    pub padding: usize,
    pub cover: &'static [u8],
}

pub fn load_all() -> Result<Vec<Profile>> {
    let lua = Lua::new();
    ensure!(
        lua.globals().get::<_, Table>("jit").is_ok(),
        "LuaJIT is required"
    );
    SCRIPTS
        .iter()
        .map(|source| {
            let table: Table = lua.load(*source).eval()?;
            let media: String = table.get("media")?;
            let (cover, mime): (&'static [u8], _) = match media.as_str() {
                "photo" => (include_bytes!("../assets/flower.jpg"), "image/jpeg"),
                "video" => (include_bytes!("../assets/segment.mp4"), "video/mp4"),
                "call" => (include_bytes!("../assets/voice.ogg"), "audio/ogg"),
                _ => anyhow::bail!("unknown cover type"),
            };
            let transport: String = table.get("transport")?;
            let path: String = table.get("path")?;
            let content_type: String = table.get("content_type")?;
            let block_size = table.get("block_size")?;
            let padding = table.get("padding")?;
            ensure!(
                matches!(transport.as_str(), "https" | "wss")
                    && path.starts_with('/')
                    && path.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'/')
                    && content_type == mime
                    && (1024..=8192).contains(&block_size)
                    && (1..=512).contains(&padding),
                "invalid profile"
            );
            let mut magic = [0; 4];
            hex::decode_to_slice(table.get::<_, String>("magic")?, &mut magic)?;
            Ok(Profile {
                name: table.get("name")?,
                https: transport == "https",
                path,
                content_type,
                magic,
                block_size,
                padding,
                cover,
            })
        })
        .collect()
}

pub fn choose(seed: &str) -> Result<usize> {
    ensure!(!seed.is_empty(), "seed must not be empty");
    let hashed = digest(&SHA256, seed.as_bytes());
    let features = hashed.as_ref();
    let model: Value = serde_json::from_str(include_str!("../assets/selector.json"))?;
    let nodes = model["nodes"].as_array().context("missing model nodes")?;
    let mut index = 0;
    for _ in 0..nodes.len() {
        let node = nodes.get(index).context("invalid model tree edge")?;
        if node[0].as_i64() == Some(-2) {
            let strategy = node[4].as_u64().context("invalid model leaf")? as usize;
            ensure!(strategy < COUNT, "model leaf outside strategy range");
            return Ok(strategy);
        }
        let feature = node[0].as_u64().context("invalid feature")? as usize;
        let threshold = node[1].as_f64().context("invalid threshold")?;
        let value = *features.get(feature).context("feature outside hash")?;
        let child = if f64::from(value) <= threshold { 2 } else { 3 };
        index = node[child].as_u64().context("invalid model tree edge")? as usize;
    }
    anyhow::bail!("model tree contains a cycle")
}

#[cfg(test)]
mod tests {
    #[test]
    fn embedded_tree_reaches_all_lua_profiles() {
        let profiles = super::load_all().unwrap();
        let mut seen = [false; super::COUNT];
        for i in 0..300 {
            seen[super::choose(&i.to_string()).unwrap()] = true;
        }
        assert!(seen.into_iter().all(|hit| hit));
        for (i, profile) in profiles.iter().enumerate() {
            assert!(profiles[..i]
                .iter()
                .all(|previous| previous.magic != profile.magic));
        }
    }
}
