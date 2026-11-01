-- CANguard Wireshark dissector.
-- This is very basic and just unpacks the KEYSHARE frame. Note that by default it uses
-- addresses from 0x15000000 to 0x15000F00 as base IDs. Patch for your use case.

-- Here are some links for future development:
-- https://wiki.wireshark.org/Lua/Dissectors#examples
-- https://www.scribd.com/document/81378537/Lua-Scripting-in-Wireshark
-- https://www.wireshark.org/docs/wsdg_html_chunked/wsluarm_modules.html

CANGUARD = Proto("canguard", "CANguard Protocol")
CANGUARD.fields.ver = ProtoField.uint8("canguard.ver", "Version", base.DEC, nil, 0xF0)
CANGUARD.fields.port = ProtoField.uint8("canguard.port", "Port", base.DEC, nil, 0x0F)
CANGUARD.fields.flag_wantsign = ProtoField.bool("canguard.flag_wantsign", "Signature Request", 8, nil, 0x01)
CANGUARD.fields.flag_withsign = ProtoField.bool("canguard.flag_withsign", "Contains Signature", 8, nil, 0x10)
CANGUARD.fields.addr = ProtoField.uint32("canguard.caller", "Caller Address", base.HEX)
CANGUARD.fields.nonce = ProtoField.uint64("canguard.nonce", "Nonce", base.HEX)
CANGUARD.fields.name = ProtoField.string("canguard.name", "Name", "Text")
CANGUARD.fields.pkey = ProtoField.bytes("canguard.pkey", "Public Key", base.BIN)
local can_ext_id = Field.new("can.id")

function CANGUARD.dissector(buffer, pinfo, tree)
    local subtree = tree:add(CANGUARD, buffer())
    subtree:append_text(", KEYSHARE")
    subtree:add(CANGUARD.fields.ver, buffer(0, 1))
    subtree:add(CANGUARD.fields.port, buffer(0, 1))
    subtree:add(CANGUARD.fields.flag_wantsign, buffer(1, 1))
    subtree:add(CANGUARD.fields.flag_withsign, buffer(1, 1))
    subtree:add_le(CANGUARD.fields.addr, buffer(4, 4))
    subtree:add(CANGUARD.fields.nonce, buffer(8, 8))
    subtree:add(CANGUARD.fields.name, buffer(16, 16))
    subtree:add(CANGUARD.fields.pkey, buffer(32, 32))
    pinfo.cols.protocol = "CANguard"
    pinfo.cols.info:set(string.format("Keyshare 0x%x -> 0x%x", buffer(4, 4):le_uint(), can_ext_id().value))
    local name = buffer(16, 16):string()
    if name then
        pinfo.cols.info:append(string.format(" (%s)", name))
    end

end

can_table = DissectorTable.get("can.extended_id")
for id = 0x15000000, 0x15000F00, 0x10 do
    can_table:add(id, CANGUARD)
end
