use std::collections::HashMap;
use std::io;
use std::sync::LazyLock;

use regex::RegexSet;

use crate::types::*;
use crate::{btf_error, BtfResult};

#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
enum OrderState {
    #[default]
    NotOrdered,
    Ordering,
    Ordered,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
enum EmitState {
    #[default]
    NotEmitted,
    Emitting,
    Emitted,
}

#[derive(Default)]
struct TypeState {
    order_state: OrderState,
    emit_state: EmitState,
    fwd_emitted: bool,
    name: String,
}

#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
enum NamedKind {
    Type,
    Ident,
}

#[derive(Debug)]
pub struct CDumperCfg {
    pub verbose: bool,
    pub union_as_struct: bool,
}

pub struct CDumper<'a> {
    btf: &'a Btf<'a>,
    cfg: CDumperCfg,
    state: Vec<TypeState>,
    names: HashMap<(NamedKind, &'a str), u32>,
    /// Decl tags, keyed by the type they are attached to. A type has no way
    /// to find its own tags, the tags point at it.
    decl_tags: HashMap<u32, Vec<&'a BtfDeclTag<'a>>>,
}

impl<'a> CDumper<'a> {
    pub fn new(btf: &'a Btf<'a>, cfg: CDumperCfg) -> CDumper<'a> {
        let mut decl_tags: HashMap<u32, Vec<&'a BtfDeclTag<'a>>> = HashMap::new();
        for t in btf.types() {
            if let BtfType::DeclTag(t) = t {
                decl_tags.entry(t.type_id).or_default().push(t);
            }
        }
        let mut dumper = CDumper {
            btf,
            cfg,
            state: Vec::new(),
            names: HashMap::new(),
            decl_tags,
        };
        dumper
            .state
            .resize_with(btf.type_cnt() as usize, Default::default);
        dumper
    }

    /// Emits the decl tags attached to `id`, either those applying to the
    /// type as a whole (`comp_idx` of -1) or to one of its members.
    fn emit_decl_tags<W>(&self, id: u32, comp_idx: i32, out: &mut W) -> io::Result<()>
    where
        W: io::Write,
    {
        let Some(tags) = self.decl_tags.get(&id) else {
            return Ok(());
        };
        for t in tags.iter().filter(|t| t.comp_idx == comp_idx) {
            if t.is_attr {
                write!(out, " __attribute__(({}))", t.name)?;
            } else {
                write!(
                    out,
                    " __attribute__((btf_decl_tag(\"{}\")))",
                    c_str_escape(t.name)
                )?;
            }
        }

        Ok(())
    }

    pub fn write_types<F, W>(&mut self, out: &mut W, mut filter: F) -> BtfResult<()>
    where
        W: io::Write,
        F: FnMut(u32, &'a BtfType<'a>) -> bool,
    {
        for id in 1..self.btf.type_cnt() {
            let bt = self.btf.type_by_id(id);
            if filter(id, bt) {
                self.write_type(id, out)?;
            }
        }
        Ok(())
    }

    pub fn dump_types<F>(&mut self, filter: F) -> BtfResult<()>
    where
        F: FnMut(u32, &'a BtfType<'a>) -> bool,
    {
        self.write_types(&mut io::stdout(), filter)
    }

    pub fn dump_type(&mut self, id: u32) -> BtfResult<()> {
        self.write_type(id, &mut io::stdout())
    }

    pub fn write_type<W>(&mut self, id: u32, out: &mut W) -> BtfResult<()>
    where
        W: io::Write,
    {
        let mut order = Vec::new();
        if self.cfg.verbose {
            println!("===================================================");
            println!("ORDERING id: {}, type: {}", id, self.btf.type_by_id(id));
        }
        self.order_type(id, false, &mut order)?;
        if self.cfg.verbose {
            for (i, &id) in order.iter().enumerate() {
                println!("ORDER #{} id: {}, type: {}", i, id, self.btf.type_by_id(id));
            }
        }
        // emit struct/union and fwds required by them in correct order
        for id in order {
            self.emit_type(id, 0, out)?;
        }
        Ok(())
    }

    fn order_type(&mut self, id: u32, has_ptr: bool, order: &mut Vec<u32>) -> BtfResult<bool> {
        if self.cfg.verbose && self.get_order_state(id) != OrderState::Ordered {
            println!(
                "ORDER TYPE id:{}, has_ptr:{}, type:{}, order_state:{:?}",
                id,
                has_ptr,
                self.btf.type_by_id(id),
                self.get_order_state(id)
            );
        }
        // order state is used to detect strong link cycles, but only for BTF kinds that are or
        // could be an independent definition (i.e., stand-alone fwd decl, enum, typedef, struct,
        // union). Ptrs, arrays, func_protos, modifiers are just means to get to these definitions.
        // Int/void don't need definitions, they are assumed to be always properly defined.
        // We also ignore datasec, var, and funcs. So for all non-defining kinds, we never even set
        // ordering state, for defining kinds we set OrderState::Ordering and subsequently
        // OrderState::Ordered only if it forms a strong link.
        match self.get_order_state(id) {
            OrderState::NotOrdered => {}
            OrderState::Ordering => match self.btf.type_by_id(id) {
                BtfType::Struct(t) | BtfType::Union(t) if has_ptr && !t.name.is_empty() => {
                    return Ok(false);
                }
                _ => {
                    return btf_error(format!(
                        "Unsatisfiable type cycle, id: {}, type: {}",
                        id,
                        self.btf.type_by_id(id)
                    ));
                }
            },
            // return true, letting typedefs know that it's ok to be emitted
            OrderState::Ordered => return Ok(true),
        }
        match self.btf.type_by_id(id) {
            BtfType::Func(_)
            | BtfType::Var(_)
            | BtfType::Datasec(_)
            | BtfType::DeclTag(_)
            | BtfType::Unknown(_) => {}
            BtfType::Void | BtfType::Int(_) | BtfType::Float(_) => {
                self.set_order_state(id, OrderState::Ordered);
                return Ok(false);
            }
            BtfType::Volatile(t) => return self.order_type(t.type_id, has_ptr, order),
            BtfType::Const(t) => return self.order_type(t.type_id, has_ptr, order),
            BtfType::Restrict(t) => return self.order_type(t.type_id, has_ptr, order),
            BtfType::TypeTag(t) => return self.order_type(t.type_id, has_ptr, order),
            BtfType::Ptr(t) => {
                let res = self.order_type(t.type_id, true, order);
                self.set_order_state(id, OrderState::Ordered);
                return res;
            }
            BtfType::Array(t) => return self.order_type(t.val_type_id, has_ptr, order),
            BtfType::FuncProto(t) => {
                let mut is_strong = self.order_type(t.res_type_id, has_ptr, order)?;
                for p in &t.params {
                    if self.order_type(p.type_id, has_ptr, order)? {
                        is_strong = true;
                    }
                }
                return Ok(is_strong);
            }
            BtfType::Struct(t) | BtfType::Union(t) => {
                // struct/union is part of strong link, only if it's embedded (so no ptr in a path)
                // or it's anonymous (so has to be defined inline, even if declared through ptr)
                if !has_ptr || t.name.is_empty() {
                    self.set_order_state(id, OrderState::Ordering);

                    for m in &t.members {
                        self.order_type(m.type_id, false, order)?;
                    }
                    // no need to explicitly order anonymous embedded struct
                    if !t.name.is_empty() {
                        order.push(id);
                    }

                    self.set_order_state(id, OrderState::Ordered);
                    // report this was strong link
                    return Ok(true);
                }
            }
            BtfType::Enum(t) => {
                if !t.name.is_empty() {
                    order.push(id);
                }
                self.set_order_state(id, OrderState::Ordered);
                // report this was strong link
                return Ok(true);
            }
            BtfType::Enum64(t) => {
                if !t.name.is_empty() {
                    order.push(id);
                }
                self.set_order_state(id, OrderState::Ordered);
                // report this was strong link
                return Ok(true);
            }
            BtfType::Fwd(t) => {
                if !t.name.is_empty() {
                    order.push(id);
                }
                self.set_order_state(id, OrderState::Ordered);
                // report this was strong link
                return Ok(true);
            }
            BtfType::Typedef(t) => {
                let is_strong = self.order_type(t.type_id, has_ptr, order)?;
                if !has_ptr || is_strong {
                    order.push(id);
                    self.set_order_state(id, OrderState::Ordered);
                    // report this was strong link
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn emit_type<W>(&mut self, id: u32, cont_id: u32, out: &mut W) -> BtfResult<()>
    where
        W: io::Write,
    {
        let top_level_def = cont_id == 0;
        if self.cfg.verbose {
            println!(
                "EMIT_TYPE id: {}, cont_id: {}, is_def: {}, state: {:?}, type: {}",
                id,
                cont_id,
                top_level_def,
                self.get_emit_state(id),
                self.btf.type_by_id(id)
            );
        }
        match self.get_emit_state(id) {
            EmitState::NotEmitted => {}
            EmitState::Emitting => {
                if self.get_fwd_emitted(id) {
                    return Ok(());
                }
                match self.btf.type_by_id(id) {
                    BtfType::Struct(t) | BtfType::Union(t) => {
                        // fwd was already emitted or no need for fwd declare if we are referencing
                        // a struct/union we are part of
                        if id == cont_id {
                            return Ok(());
                        }
                        if t.name.is_empty() {
                            return btf_error(format!(
                                "anonymous struct loop, id: {}, type: {}",
                                id,
                                self.btf.type_by_id(id)
                            ));
                        }
                        if self.emit_composite_fwd(id, t, out)? {
                            writeln!(out, ";\n")?;
                        }
                        self.set_fwd_emitted(id, true);
                        return Ok(());
                    }
                    BtfType::Typedef(t) => {
                        // for typedef fwd_emitted means typedef definition was emitted, but it can
                        // be used only for "weak" references through pointer only
                        if self.emit_typedef_def(id, t, 0, out)? {
                            writeln!(out, ";\n")?;
                        }
                        self.set_fwd_emitted(id, true);
                        return Ok(());
                    }
                    _ => return Ok(()),
                };
            }
            EmitState::Emitted => return Ok(()),
        }

        if top_level_def && self.btf.type_by_id(id).name().is_empty() {
            return btf_error(format!(
                "unexpected nameless definition, id: {}, type: {}",
                id,
                self.btf.type_by_id(id)
            ));
        }

        match self.btf.type_by_id(id) {
            BtfType::Func(_)
            | BtfType::Var(_)
            | BtfType::Datasec(_)
            | BtfType::DeclTag(_)
            | BtfType::Unknown(_) => {}
            BtfType::Void | BtfType::Int(_) | BtfType::Float(_) => {}
            BtfType::Volatile(t) => self.emit_type(t.type_id, cont_id, out)?,
            BtfType::Const(t) => self.emit_type(t.type_id, cont_id, out)?,
            BtfType::Restrict(t) => self.emit_type(t.type_id, cont_id, out)?,
            BtfType::TypeTag(t) => self.emit_type(t.type_id, cont_id, out)?,
            BtfType::Ptr(t) => self.emit_type(t.type_id, cont_id, out)?,
            BtfType::Array(t) => self.emit_type(t.val_type_id, cont_id, out)?,
            BtfType::FuncProto(t) => {
                self.emit_type(t.res_type_id, cont_id, out)?;
                for p in &t.params {
                    self.emit_type(p.type_id, cont_id, out)?;
                }
            }
            BtfType::Struct(t) | BtfType::Union(t) => {
                self.set_emit_state(id, EmitState::Emitting);
                if top_level_def || t.name.is_empty() {
                    // top-level struct definition or embedded anonymous struct, ensure all field
                    // types have their fwds declared
                    for m in &t.members {
                        self.emit_type(
                            m.type_id,
                            if t.name.is_empty() { cont_id } else { id },
                            out,
                        )?;
                    }
                } else if !self.get_fwd_emitted(id) && id != cont_id {
                    if self.emit_composite_fwd(id, t, out)? {
                        writeln!(out, ";\n")?;
                    }
                    self.set_fwd_emitted(id, true);
                }
                if top_level_def {
                    self.emit_composite_def(id, t, 0, out)?;
                    writeln!(out, ";\n")?;
                    self.set_emit_state(id, EmitState::Emitted);
                } else {
                    self.set_emit_state(id, EmitState::NotEmitted);
                }
            }
            BtfType::Enum(t) => {
                if top_level_def {
                    self.emit_enum_def(id, t, 0, out)?;
                    writeln!(out, ";\n")?;
                }
                self.set_emit_state(id, EmitState::Emitted);
            }
            BtfType::Enum64(t) => {
                if top_level_def {
                    self.emit_enum64_def(id, t, 0, out)?;
                    writeln!(out, ";\n")?;
                }
                self.set_emit_state(id, EmitState::Emitted);
            }
            BtfType::Fwd(t) => {
                self.emit_fwd_def(id, t, out)?;
                writeln!(out, ";\n")?;
                self.set_emit_state(id, EmitState::Emitted);
            }
            BtfType::Typedef(t) => {
                self.set_emit_state(id, EmitState::Emitting);
                self.emit_type(t.type_id, id, out)?;
                if !self.get_fwd_emitted(id) {
                    // emit typedef right now, if someone depends on it "weakly" (though pointer)
                    if self.emit_typedef_def(id, t, 0, out)? {
                        writeln!(out, ";\n")?;
                    }
                    self.set_fwd_emitted(id, true);
                }
                self.set_emit_state(id, EmitState::Emitted);
            }
        }
        Ok(())
    }

    fn get_fwd_emitted(&self, id: u32) -> bool {
        self.state[id as usize].fwd_emitted
    }

    fn set_fwd_emitted(&mut self, id: u32, emitted: bool) {
        self.state[id as usize].fwd_emitted = emitted;
    }

    fn get_order_state(&self, id: u32) -> OrderState {
        self.state[id as usize].order_state
    }

    fn set_order_state(&mut self, id: u32, state: OrderState) {
        self.state[id as usize].order_state = state;
    }

    fn get_emit_state(&self, id: u32) -> EmitState {
        self.state[id as usize].emit_state
    }

    fn set_emit_state(&mut self, id: u32, state: EmitState) {
        self.state[id as usize].emit_state = state;
    }

    fn emit_composite_fwd<W>(
        &mut self,
        id: u32,
        t: &'a BtfComposite,
        out: &mut W,
    ) -> io::Result<bool>
    where
        W: io::Write,
    {
        if NAMES_BLACKLIST.is_match(t.name) {
            return Ok(false);
        }
        let keyword = if !t.is_struct && self.cfg.union_as_struct {
            "struct /*union*/"
        } else if t.is_struct {
            "struct"
        } else {
            "union"
        };
        writeln!(
            out,
            "{} {}",
            keyword,
            self.resolve_type_name(NamedKind::Type, id, t.name)
        )?;
        Ok(true)
    }

    fn emit_composite_def<W>(
        &mut self,
        id: u32,
        t: &'a BtfComposite,
        lvl: usize,
        out: &mut W,
    ) -> io::Result<()>
    where
        W: io::Write,
    {
        if NAMES_BLACKLIST.is_match(t.name) {
            return Ok(());
        }
        let keyword = if !t.is_struct && self.cfg.union_as_struct {
            "struct /*union*/"
        } else if t.is_struct {
            "struct"
        } else {
            "union"
        };
        let packed = self.is_struct_packed(id, t);
        let name = self.resolve_type_name(NamedKind::Type, id, t.name);
        write!(out, "{}{}{} {{", keyword, sep(&name), name)?;
        let mut offset = 0;
        for (i, m) in t.members.iter().enumerate() {
            self.emit_bit_padding(offset, m, packed, lvl + 1, out)?;

            write!(out, "\n{}", pfx(lvl + 1))?;
            self.emit_type_decl(m.type_id, m.name, lvl + 1, out)?;

            if m.bit_size == 0 {
                offset = m.bit_offset + self.btf.get_size_of(m.type_id) * 8;
            } else {
                write!(out, ": {}", m.bit_size)?;
                offset = m.bit_offset + m.bit_size as u32;
            }
            self.emit_decl_tags(id, i as i32, out)?;
            write!(out, ";")?;
        }
        if !t.members.is_empty() {
            writeln!(out)?;
        }
        write!(out, "{}}}", pfx(lvl))?;
        if packed {
            write!(out, " __attribute__((packed))")?;
        }
        self.emit_decl_tags(id, -1, out)?;
        Ok(())
    }

    fn is_struct_packed(&self, id: u32, t: &BtfComposite) -> bool {
        if !t.is_struct {
            return false;
        }
        // size of a struct has to be a multiple of its alignment
        if !t.sz.is_multiple_of(self.btf.get_align_of(id)) {
            return true;
        }
        // all the non-bitfield fields have to be naturally aligned
        for m in &t.members {
            if m.bit_size == 0 && m.bit_offset % (self.btf.get_align_of(m.type_id) * 8) != 0 {
                return true;
            }
        }
        // even if original struct was marked as packed, we haven't detected any misalignment, so
        // there is no effect of packedness for given struct
        false
    }

    fn emit_bit_padding<W>(
        &self,
        offset: u32,
        m: &BtfMember,
        packed: bool,
        lvl: usize,
        out: &mut W,
    ) -> io::Result<()>
    where
        W: io::Write,
    {
        if offset >= m.bit_offset {
            return Ok(());
        }
        let mut bit_diff = m.bit_offset - offset;
        let align = if packed {
            1
        } else {
            self.btf.get_align_of(m.type_id)
        };
        if m.bit_size == 0 && bit_diff < align * 8 {
            // natural padding will take care of a gap
            return Ok(());
        }
        let ptr_sz_bits = self.btf.ptr_sz() * 8;
        while bit_diff > 0 {
            let (pad_type, pad_bits) = if ptr_sz_bits > 32 && bit_diff > 32 {
                ("long", CDumper::chip_away_bits(bit_diff, ptr_sz_bits))
            } else if bit_diff > 16 {
                ("int", CDumper::chip_away_bits(bit_diff, 32))
            } else if bit_diff > 8 {
                ("short", CDumper::chip_away_bits(bit_diff, 16))
            } else {
                ("char", CDumper::chip_away_bits(bit_diff, 8))
            };
            bit_diff -= pad_bits;
            write!(out, "\n{}{}: {};", pfx(lvl), pad_type, pad_bits)?;
        }
        Ok(())
    }

    fn chip_away_bits(total: u32, at_most: u32) -> u32 {
        if total.is_multiple_of(at_most) {
            at_most
        } else {
            total % at_most
        }
    }

    fn emit_enum_def<W>(
        &mut self,
        id: u32,
        t: &'a BtfEnum,
        lvl: usize,
        out: &mut W,
    ) -> io::Result<()>
    where
        W: io::Write,
    {
        if NAMES_BLACKLIST.is_match(t.name) {
            return Ok(());
        }
        let name = self.resolve_type_name(NamedKind::Type, id, t.name);
        if t.values.is_empty() {
            // enum fwd
            write!(out, "enum{}{}", sep(&name), name)?;
        } else {
            write!(out, "enum{}{} {{", sep(&name), name)?;
            for v in &t.values {
                let val_uniq_name = self.resolve_name(NamedKind::Ident, v.name);
                write!(
                    out,
                    "\n{}{} = {},",
                    pfx(lvl + 1),
                    val_uniq_name,
                    v.value_str(t.signed)
                )?;
            }
            write!(out, "\n{}}}", pfx(lvl))?;
        }

        Ok(())
    }

    fn emit_enum64_def<W>(
        &mut self,
        id: u32,
        t: &'a BtfEnum64,
        lvl: usize,
        out: &mut W,
    ) -> io::Result<()>
    where
        W: io::Write,
    {
        if NAMES_BLACKLIST.is_match(t.name) {
            return Ok(());
        }
        let name = self.resolve_type_name(NamedKind::Type, id, t.name);
        if t.values.is_empty() {
            // enum fwd
            write!(out, "enum{}{}", sep(&name), name)?;
        } else {
            write!(out, "enum{}{} {{", sep(&name), name)?;
            for v in &t.values {
                let val_uniq_name = self.resolve_name(NamedKind::Ident, v.name);
                if t.signed && v.value == i64::MIN {
                    // C has no negative literals. Writing the magnitude of
                    // i64::MIN negates a literal too large for long long, so
                    // it becomes unsigned and the enumerator comes out
                    // positive. Spell it the way <stdint.h> spells INT64_MIN.
                    write!(
                        out,
                        "\n{}{} = ({}LL - 1),",
                        pfx(lvl + 1),
                        val_uniq_name,
                        i64::MIN + 1
                    )?;
                } else {
                    write!(
                        out,
                        "\n{}{} = {}{},",
                        pfx(lvl + 1),
                        val_uniq_name,
                        v.value_str(t.signed),
                        if t.signed { "LL" } else { "ULL" }
                    )?;
                }
            }
            write!(out, "\n{}}}", pfx(lvl))?;
        }

        Ok(())
    }

    fn emit_fwd_def<W>(&mut self, id: u32, t: &'a BtfFwd, out: &mut W) -> io::Result<()>
    where
        W: io::Write,
    {
        if NAMES_BLACKLIST.is_match(t.name) {
            return Ok(());
        }
        let name = self.resolve_type_name(NamedKind::Type, id, t.name);
        match t.kind {
            BtfFwdKind::Struct => {
                write!(out, "struct {name}")?;
            }
            BtfFwdKind::Union => {
                if self.cfg.union_as_struct {
                    write!(out, "struct /*union*/ {name}")?;
                } else {
                    write!(out, "union {name}")?;
                }
            }
        }

        Ok(())
    }

    fn emit_typedef_def<W>(
        &mut self,
        id: u32,
        t: &'a BtfTypedef,
        lvl: usize,
        out: &mut W,
    ) -> io::Result<bool>
    where
        W: io::Write,
    {
        if NAMES_BLACKLIST.is_match(t.name) {
            return Ok(false);
        }
        let name = self.resolve_type_name(NamedKind::Ident, id, t.name);
        write!(out, "typedef ")?;
        self.emit_type_decl(t.type_id, &name, lvl, out)?;
        self.emit_decl_tags(id, -1, out)?;
        Ok(true)
    }

    fn emit_type_decl<W>(
        &mut self,
        mut id: u32,
        fname: &str,
        lvl: usize,
        out: &mut W,
    ) -> io::Result<()>
    where
        W: io::Write,
    {
        // This algorithm emits correct C syntax for any type definition.
        //
        // For most types it's trivial, but there are few quirky type declaration  cases worth
        // mentioning:
        //   - function prototypes;
        //   - arrays;
        //   - const/volatile/restrict for pointers vs other types.
        // See Peter van der Linden's "Expert C Programming: Deep C Secrets", Ch.3 "Unscrambling
        // Declarations in C" for good discussion of this topic.
        //
        // This algorithm is in reverse to van der Linden's parsing algorithm. It goes from
        // structured BTF representation of type declaration to a valid compilable C syntax.
        let mut chain = Vec::new();
        loop {
            chain.push(id);
            match self.btf.type_by_id(id) {
                BtfType::Ptr(t) => id = t.type_id,
                BtfType::Const(t) => id = t.type_id,
                BtfType::Volatile(t) => id = t.type_id,
                BtfType::Restrict(t) => id = t.type_id,
                BtfType::Array(t) => id = t.val_type_id,
                BtfType::FuncProto(t) => id = t.res_type_id,
                BtfType::TypeTag(t) => id = t.type_id,
                BtfType::Var(_) | BtfType::Datasec(_) | BtfType::Func(_) => {
                    chain.pop();
                    write!(out, "!@#! UNEXPECT TYPE DECL CHAIN ")?;
                    for parent_id in chain.iter().rev() {
                        write!(out, "[{parent_id}] --> ")?;
                    }
                    write!(out, "[{}] {}", id, self.btf.type_by_id(id))?;
                    return Ok(());
                }
                _ => break,
            }
        }
        self.emit_type_chain(chain, fname, lvl, out)
    }

    fn emit_type_chain<W>(
        &mut self,
        mut chain: Vec<u32>,
        fname: &str,
        lvl: usize,
        out: &mut W,
    ) -> io::Result<()>
    where
        W: io::Write,
    {
        // default to true, in case we have single ptr in a chain. E.g., in ptr -> func_proto case.
        // func_proto will start a new emit_type_chain with just ptr, which should be emitted as
        // (*) or (*<fname>), so we don't want to preprend space for that last ptr.
        let mut last_was_ptr = true;
        while let Some(id) = chain.pop() {
            match self.btf.type_by_id(id) {
                BtfType::Void => {
                    self.emit_mods(&mut chain, out)?;
                    write!(out, "void")?;
                }
                BtfType::Int(t) => {
                    self.emit_mods(&mut chain, out)?;
                    write!(out, "{}", t.name)?;
                }
                BtfType::Struct(t) | BtfType::Union(t) => {
                    self.emit_mods(&mut chain, out)?;
                    if t.name.is_empty() {
                        self.emit_composite_def(id, t, lvl, out)?; // inline anonymous struct
                    } else {
                        self.emit_composite_fwd(id, t, out)?;
                    }
                }
                BtfType::Enum(t) => {
                    self.emit_mods(&mut chain, out)?;
                    if t.name.is_empty() {
                        self.emit_enum_def(id, t, lvl, out)?; // inline anonymous enum
                    } else {
                        let uniq_name = self.resolve_type_name(NamedKind::Type, id, t.name);
                        write!(out, "enum {}", uniq_name)?;
                    }
                }
                BtfType::Enum64(t) => {
                    self.emit_mods(&mut chain, out)?;
                    if t.name.is_empty() {
                        self.emit_enum64_def(id, t, lvl, out)?; // inline anonymous enum
                    } else {
                        let uniq_name = self.resolve_type_name(NamedKind::Type, id, t.name);
                        write!(out, "enum {}", uniq_name)?;
                    }
                }
                BtfType::Fwd(t) => {
                    self.emit_mods(&mut chain, out)?;
                    self.emit_fwd_def(id, t, out)?;
                }
                BtfType::Typedef(t) => {
                    self.emit_mods(&mut chain, out)?;
                    let uniq_name = self.resolve_type_name(NamedKind::Ident, id, t.name);
                    write!(out, "{}", uniq_name)?;
                }
                BtfType::Ptr(_) => {
                    if last_was_ptr {
                        write!(out, "*")?;
                    } else {
                        write!(out, " *")?;
                    }
                }
                BtfType::Volatile(_) => {
                    write!(out, " volatile")?;
                }
                BtfType::Const(_) => {
                    write!(out, " const")?;
                }
                BtfType::Restrict(_) => {
                    write!(out, " restrict")?;
                }
                BtfType::Array(t) => {
                    // GCC has a bug (https://gcc.gnu.org/bugzilla/show_bug.cgi?id=8354) which
                    // causes it to emit extra const/volatile modifier for array, if array's
                    // element type has const/volatile modifier. Clang doesn't do that.
                    // In general, it doesn't seem very meaningful to have a const/volatile
                    // modifier for array, so we are going to silently skip them here.
                    while let Some(id) = chain.pop() {
                        match self.btf.type_by_id(id) {
                            BtfType::Volatile(_) | BtfType::Const(_) | BtfType::Restrict(_) => {}
                            _ => {
                                chain.push(id);
                                break;
                            }
                        }
                    }
                    if let Some(&next_id) = chain.last() {
                        let t = self.btf.type_by_id(next_id);
                        if !fname.is_empty() && !last_was_ptr {
                            write!(out, " ")?;
                        }
                        if t.kind() != BtfKind::Array {
                            write!(out, "(")?;
                        }
                        self.emit_type_chain(chain, fname, lvl, out)?;
                        if t.kind() != BtfKind::Array {
                            write!(out, ")")?;
                        }
                    } else {
                        self.emit_name(fname, last_was_ptr, out)?;
                    }
                    write!(out, "[{}]", t.nelems)?;
                    return Ok(());
                }
                BtfType::FuncProto(t) => {
                    self.emit_mods(&mut chain, out)?;
                    if chain.is_empty() {
                        self.emit_name(fname, last_was_ptr, out)?;
                    } else {
                        write!(out, " (")?;
                        self.emit_type_chain(chain, fname, lvl, out)?;
                        write!(out, ")")?;
                    }
                    write!(out, "(")?;
                    //
                    // Clang for BPF target generates func_proto with no args as a func_proto with
                    // a single void arg (i.e., <ret-type> (*f)(void) vs just <ret_type> (*f)()).
                    // We are going to pretend there are no args for such case.
                    let arg_cnt = t.params.len();
                    if arg_cnt == 1 && t.params[0].type_id == 0 {
                        write!(out, ")")?;
                        return Ok(());
                    }

                    for (i, p) in t.params.iter().enumerate() {
                        if i > 0 {
                            write!(out, ", ")?;
                        }
                        // func_proto with vararg has last arg of type 'void'
                        if i == arg_cnt - 1 && t.params[arg_cnt - 1].type_id == 0 {
                            write!(out, "...")?;
                        } else {
                            self.emit_type_decl(p.type_id, p.name, lvl, out)?;
                        }
                    }
                    write!(out, ")")?;
                    return Ok(());
                }
                BtfType::Float(t) => {
                    self.emit_mods(&mut chain, out)?;
                    write!(out, "{}", t.name)?;
                }
                BtfType::TypeTag(t) => {
                    self.emit_mods(&mut chain, out)?;
                    if t.is_attr {
                        write!(out, " __attribute__(({}))", t.name)?;
                    } else {
                        write!(
                            out,
                            " __attribute__((btf_type_tag(\"{}\")))",
                            c_str_escape(t.name)
                        )?;
                    }
                }
                BtfType::Func(_)
                | BtfType::Var(_)
                | BtfType::Datasec(_)
                | BtfType::DeclTag(_)
                | BtfType::Unknown(_) => {
                    write!(
                        out,
                        "!@#! UNEXPECT TYPE DECL id: {}, type: {}",
                        id,
                        self.btf.type_by_id(id)
                    )?;
                }
            }
            if let BtfType::Ptr(_) = self.btf.type_by_id(id) {
                last_was_ptr = true;
            } else {
                last_was_ptr = false;
            }
        }
        self.emit_name(fname, last_was_ptr, out)
    }

    fn emit_name<W>(&self, fname: &str, last_was_ptr: bool, out: &mut W) -> io::Result<()>
    where
        W: io::Write,
    {
        if last_was_ptr {
            write!(out, "{fname}")?;
        } else {
            write!(out, "{}{}", sep(fname), fname)?;
        }

        Ok(())
    }

    fn emit_mods<W>(&self, chain: &mut Vec<u32>, out: &mut W) -> io::Result<()>
    where
        W: io::Write,
    {
        while let Some(id) = chain.pop() {
            match self.btf.type_by_id(id) {
                BtfType::Volatile(_) => {
                    write!(out, "volatile ")?;
                }
                BtfType::Const(_) => {
                    write!(out, "const ")?;
                }
                BtfType::Restrict(_) => {
                    write!(out, "restrict ")?;
                }
                _ => {
                    chain.push(id);
                    break;
                }
            }
        }

        Ok(())
    }

    fn resolve_type_name(&mut self, kind: NamedKind, id: u32, name: &'a str) -> String {
        if name.is_empty() {
            return EMPTY.to_owned();
        }
        let s = &mut self.state[id as usize];
        if s.name.is_empty() {
            let version = self.names.entry((kind, name)).or_insert(0);
            *version += 1;
            if *version == 1 {
                s.name = name.to_string()
            } else {
                s.name = format!("{name}___{version}")
            }
        }
        s.name.clone()
    }

    fn resolve_name(&mut self, kind: NamedKind, name: &'a str) -> String {
        let version = self.names.entry((kind, name)).or_insert(0);
        *version += 1;
        if *version == 1 {
            name.to_string()
        } else {
            format!("{name}___{version}")
        }
    }
}

/// Escapes a BTF string for emission inside a C string literal. Tag names
/// are arbitrary strings, so a quote or a backslash in one would otherwise
/// end the literal early or be re-read as an escape sequence.
fn c_str_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

static NAMES_BLACKLIST: LazyLock<RegexSet> =
    LazyLock::new(|| RegexSet::new(["__builtin_va_list"]).expect("invalid blacklist regexes"));

const EMPTY: &str = "";
const SPACE: &str = " ";
const PREFIXES: &str = "\t\t\t\t\t\t\t\t\t\t\t\t";

fn sep(name: &str) -> &str {
    if name.is_empty() {
        EMPTY
    } else {
        SPACE
    }
}

fn pfx(lvl: usize) -> &'static str {
    if lvl >= PREFIXES.len() {
        PREFIXES
    } else {
        &PREFIXES[0..lvl]
    }
}
