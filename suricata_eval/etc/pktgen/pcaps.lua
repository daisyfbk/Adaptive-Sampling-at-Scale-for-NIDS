package.path = package.path ..";?.lua;test/?.lua;app/?.lua;"

require "Pktgen"

port = 0
time_to_run = 60
output_folder = "/home/hbeckerbrum/NIDS_project/suricata_eval/scripts/../results/big_scenario//8_cores/proposal/loop_1/"

pktgen.pcap(port, "on");
pktgen.set(port, "count", 1493761200)
pktgen.delay(10000);

pktgen.page("main")

pktgen.start(port);
pktgen.sleep(time_to_run);
pktgen.stop(port);

pktgen.delay(1000); --Important delay

local stats = pktgen.portStats(port)
local file = io.open(output_folder.."pktgen.log", "w")
if file then
    file:write("Lua Version      : " .. pktgen.info.Lua_Version .. "\n")
    file:write("Pktgen Version   : " .. pktgen.info.Pktgen_Version .. "\n")
    file:write("Port Count       : " .. pktgen.portCount() .. "\n")
    file:write("Port Statistics  : \n")
    local function printStats(t, indent)
        indent = indent or "  "
        for k, v in pairs(t) do
            if type(v) == "table" and k ~= "qstats" then
                file:write(indent .. k .. " :\n")
                printStats(v, indent .. "  ")
            else
                file:write(string.format("%s%-20s : %s\n", indent, k, v))
            end
        end
    end
    printStats(stats)

    file:close()
end

pktgen.quit();
