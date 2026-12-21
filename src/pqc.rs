use crate::ast::{FieldDecl, Span, StructDecl, Type};

pub(crate) const KEYGEN: &str = "crypto_mlkem768_keygen";
pub(crate) const ENCAPS: &str = "crypto_mlkem768_encapsulate";
pub(crate) const DECAPS: &str = "crypto_mlkem768_decapsulate";
pub(crate) const KEY_PAIR: &str = "MlKem768KeyPair";
pub(crate) const ENCAPSULATION: &str = "MlKem768Encapsulation";
pub(crate) const PUBLIC_KEY: Type = Type::Bytes(1184);
pub(crate) const CIPHERTEXT: Type = Type::Bytes(1088);
pub(crate) const XWING_KEYGEN: &str = "crypto_xwing_keygen";
pub(crate) const XWING_ENCAPS: &str = "crypto_xwing_encapsulate";
pub(crate) const XWING_DECAPS: &str = "crypto_xwing_decapsulate";
pub(crate) const XWING_KEY_PAIR: &str = "XWingKeyPair";
pub(crate) const XWING_ENCAPSULATION: &str = "XWingEncapsulation";
pub(crate) const XWING_PUBLIC_KEY: Type = Type::Bytes(1216);
pub(crate) const XWING_CIPHERTEXT: Type = Type::Bytes(1120);

pub(crate) struct Builtin {
    pub params: Vec<Type>,
    pub ret: Type,
    pub rng: bool,
    pub xwing: bool,
}

pub(crate) const BUILTINS: [&str; 6] = [
    KEYGEN,
    ENCAPS,
    DECAPS,
    XWING_KEYGEN,
    XWING_ENCAPS,
    XWING_DECAPS,
];

pub(crate) fn builtin(name: &str) -> Option<Builtin> {
    let result = |ty| Type::Res(Box::new(ty), Box::new(Type::Str));
    let named = |name: &str| Type::Named(name.into());
    let (params, ret, rng, xwing) = match name {
        KEYGEN => (vec![], named(KEY_PAIR), true, false),
        ENCAPS => (vec![PUBLIC_KEY], result(named(ENCAPSULATION)), true, false),
        DECAPS => (
            vec![private_key(), CIPHERTEXT],
            result(shared_secret()),
            false,
            false,
        ),
        XWING_KEYGEN => (vec![], named(XWING_KEY_PAIR), true, true),
        XWING_ENCAPS => (
            vec![XWING_PUBLIC_KEY],
            result(named(XWING_ENCAPSULATION)),
            true,
            true,
        ),
        XWING_DECAPS => (
            vec![shared_secret(), XWING_CIPHERTEXT],
            shared_secret(),
            false,
            true,
        ),
        _ => return None,
    };
    Some(Builtin {
        params,
        ret,
        rng,
        xwing,
    })
}

pub(crate) fn private_key() -> Type {
    Type::Secret(Box::new(Type::Bytes(2400)))
}

pub(crate) fn shared_secret() -> Type {
    Type::Secret(Box::new(Type::Bytes(32)))
}

pub(crate) fn structs() -> [StructDecl; 4] {
    let span = Span { file_id: 0, line: 0, col: 0 };
    let make_struct = |name: &str, fields: [(&str, Type); 2]| StructDecl {
        is_pub: true,
        is_linear: false,
        name: name.into(),
        fields: fields
            .into_iter()
            .map(|(name, ty)| FieldDecl {
                name: name.into(),
                ty,
                span,
            })
            .collect(),
        span,
    };
    [
        make_struct(
            KEY_PAIR,
            [("public_key", PUBLIC_KEY), ("private_key", private_key())],
        ),
        make_struct(
            ENCAPSULATION,
            [
                ("ciphertext", CIPHERTEXT),
                ("shared_secret", shared_secret()),
            ],
        ),
        make_struct(
            XWING_KEY_PAIR,
            [
                ("public_key", XWING_PUBLIC_KEY),
                ("private_key", shared_secret()),
            ],
        ),
        make_struct(
            XWING_ENCAPSULATION,
            [
                ("ciphertext", XWING_CIPHERTEXT),
                ("shared_secret", shared_secret()),
            ],
        ),
    ]
}

pub(crate) fn contains_secret(ty: &Type) -> bool {
    match ty {
        Type::Secret(_) => true,
        Type::Named(name) => matches!(
            name.as_str(),
            KEY_PAIR | ENCAPSULATION | XWING_KEY_PAIR | XWING_ENCAPSULATION
        ),
        Type::Res(ok, err) => contains_secret(ok) || contains_secret(err),
        Type::Opt(inner) => contains_secret(inner),
        _ => false,
    }
}
