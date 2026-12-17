use super::*;

/// 同一治理视图内按服务端顺序合并的记录。未受管的本地查询可以没有治理视图。
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Listing<T = Value, V = Value> {
    pub items: Vec<T>,
    pub view: V,
}

/// 服务端返回的一页记录，保留游标供调用方继续查询。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Page<T = Value, V = Value> {
    pub items: Vec<T>,
    pub view: V,
    pub next_cursor: Option<String>,
}

impl From<Listing<Value, Value>> for Value {
    fn from(list: Listing<Value, Value>) -> Value {
        Value::Object(
            [
                ("items".to_owned(), Value::Array(list.items)),
                ("view".to_owned(), list.view),
                ("next_cursor".to_owned(), Value::Null),
            ]
            .into_iter()
            .collect(),
        )
    }
}

impl Client {
    /// 读取完整集合。视图变化时丢弃部分结果，由调用方决定是否重新查询。
    pub fn list(&self, collection: Collection) -> Result<Listing, ClientError> {
        self.list_pages(collection)
    }

    fn list_pages(&self, collection: Collection) -> Result<Listing, ClientError> {
        self.collect_pages(
            collection.method(),
            collection.max_items(),
            matches!(collection, Collection::Neighbors | Collection::Paths),
            |cursor, limit| json!({"cursor": cursor, "limit": limit}),
        )
    }

    fn collect_pages(
        &self,
        method: Method,
        max_items: usize,
        allow_null_view: bool,
        mut params: impl FnMut(Option<&str>, usize) -> Value,
    ) -> Result<Listing, ClientError> {
        let mut items = Vec::new();
        let mut view = None;
        let mut cursor = None;
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let mut page = self
                .call(method, params(cursor.as_deref(), PAGE_LIMIT))
                .map_err(|error| match error {
                    ClientError::Rejected { code, .. } if code == "CURSOR_EXPIRED" => {
                        ClientError::ViewChanged
                    }
                    other => other,
                })?;
            let mut current = page
                .get_mut("view")
                .ok_or(ClientError::InvalidResponse)?
                .take();
            match &mut current {
                Value::Object(fields) => {
                    fields.remove("observed_at");
                }
                Value::Null if allow_null_view => {}
                _ => return Err(ClientError::InvalidResponse),
            }
            if view.get_or_insert_with(|| current.clone()) != &current {
                return Err(ClientError::ViewChanged);
            }
            let rows = page
                .get_mut("items")
                .and_then(Value::as_array_mut)
                .ok_or(ClientError::InvalidResponse)?;
            if rows.len() > PAGE_LIMIT || items.len() + rows.len() > max_items {
                return Err(ClientError::InvalidResponse);
            }
            let progressed = !rows.is_empty();
            items.append(rows);
            match page.get_mut("next_cursor").map(Value::take) {
                Some(Value::Null) => {
                    return Ok(Listing {
                        items,
                        view: current,
                    });
                }
                Some(Value::String(next))
                    if progressed && !next.is_empty() && seen.insert(next.clone()) =>
                {
                    cursor = Some(next);
                }
                _ => return Err(ClientError::InvalidResponse),
            }
        }
    }

    pub(super) fn list_typed<T, V>(
        &self,
        collection: Collection,
    ) -> Result<Listing<T, V>, ClientError>
    where
        T: DeserializeOwned,
        V: DeserializeOwned,
    {
        let listing = self.list_pages(collection)?;
        Self::decode_listing(listing)
    }

    pub(super) fn paged_typed<T, V>(
        &self,
        method: Method,
        base: Value,
        max_items: usize,
    ) -> Result<Listing<T, V>, ClientError>
    where
        T: DeserializeOwned,
        V: DeserializeOwned,
    {
        self.paged_typed_view(method, base, max_items, false)
    }

    pub(super) fn paged_typed_view<T, V>(
        &self,
        method: Method,
        base: Value,
        max_items: usize,
        allow_null_view: bool,
    ) -> Result<Listing<T, V>, ClientError>
    where
        T: DeserializeOwned,
        V: DeserializeOwned,
    {
        let listing = self.collect_pages(method, max_items, allow_null_view, |cursor, limit| {
            let mut params = base.clone();
            params["cursor"] = json!(cursor);
            params["limit"] = json!(limit);
            params
        })?;
        Self::decode_listing(listing)
    }

    fn decode_listing<T, V>(listing: Listing) -> Result<Listing<T, V>, ClientError>
    where
        T: DeserializeOwned,
        V: DeserializeOwned,
    {
        let items = listing
            .items
            .into_iter()
            .map(|item| serde_json::from_value(item).map_err(|_| ClientError::InvalidResponse))
            .collect::<Result<Vec<_>, _>>()?;
        let view =
            serde_json::from_value(listing.view).map_err(|_| ClientError::InvalidResponse)?;
        Ok(Listing { items, view })
    }
}
