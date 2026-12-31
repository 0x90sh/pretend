//! `derive(Keep)`: writes all fields in order, for an enum preceded by the number of the variant.

use proc_macro::{Delimiter, Group, TokenStream, TokenTree as T};

fn split(g: &Group) -> Vec<Vec<T>> {
    let (mut out, mut depth, mut arrow) = (vec![vec![]], 0, false);
    for t in g.stream() {
        let c = if let T::Punct(p) = &t { p.as_char() } else { ' ' };
        match c {
            '<' => depth += 1,
            '>' if !arrow => depth -= 1,
            ',' if depth == 0 => {
                out.push(vec![]);
                continue;
            }
            _ => {}
        }
        arrow = c == '-';
        out.last_mut().unwrap().push(t)
    }
    out.retain(|v| !v.is_empty());
    out
}

fn bare(v: &[T]) -> &[T] {
    match v {
        [T::Punct(p), T::Group(_), rest @ ..] if p.as_char() == '#' => bare(rest),
        [T::Ident(i), T::Group(g), rest @ ..] if i.to_string() == "pub" && g.delimiter() == Delimiter::Parenthesis => {
            bare(rest)
        }
        [T::Ident(i), rest @ ..] if i.to_string() == "pub" => bare(rest),
        _ => v,
    }
}

fn value(body: Option<&T>, f: &dyn Fn(&str) -> String) -> (String, String) {
    let Some(T::Group(g)) = body else { return Default::default() };
    let named = g.delimiter() == Delimiter::Brace;
    let (mut all, mut put) = (String::new(), String::new());
    for (n, x) in split(g).iter().enumerate() {
        let name = if named { bare(x)[0].to_string() } else { n.to_string() };
        let short = name.trim_start_matches("r#");
        all += &if named { format!("{name}: {}, ", f(short)) } else { format!("{}, ", f(short)) };
        put += &format!("::pretend_keep::State::put(x_{short}, o);")
    }
    (if named { format!("{{ {all} }}") } else { format!("({all})") }, put)
}

#[proc_macro_derive(Keep)]
pub fn keep(item: TokenStream) -> TokenStream {
    let all: Vec<T> = item.into_iter().collect();
    let v = bare(&all);
    let (what, name) = (v[0].to_string(), v[1].to_string());
    let body = v.iter().find(|t| matches!(t, T::Group(_)));
    let read = |b| value(b, &|_| "::pretend_keep::State::get(i)?".into()).0;
    let take = |b| value(b, &|n| format!("x_{n}"));
    let (put, get) = if what == "enum" {
        let Some(T::Group(g)) = body else { unreachable!() };
        let (mut put, mut get) = (String::new(), String::new());
        for (n, x) in split(g).iter().enumerate() {
            let x = bare(x);
            let b = x.get(1).filter(|t| matches!(t, T::Group(_)));
            let (pattern, lines) = take(b);
            put += &format!("Self::{} {pattern} => {{ o.count({n}); {lines} }}", x[0]);
            get += &format!("{n} => Self::{} {},", x[0], read(b))
        }
        (
            format!("match self {{ {put} }}"),
            format!("Ok(match i.count()? {{ {get} _ => return Err(::pretend_keep::Bad) }})"),
        )
    } else {
        let (pattern, lines) = take(body);
        (format!("let Self {pattern} = self; {lines}"), format!("Ok(Self {})", read(body)))
    };
    let text = format!("impl ::pretend_keep::State for {name} {{ fn put(&self, o: &mut ::pretend_keep::Out) {{ {put} }} fn get(i: &mut ::pretend_keep::In) -> Result<Self, ::pretend_keep::Bad> {{ {get} }} }}");
    text.parse().unwrap()
}
