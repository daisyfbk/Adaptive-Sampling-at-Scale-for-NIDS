package.path = package.path ..";?.lua;test/?.lua;app/?.lua;"

require "Pktgen"

port = 0
time_to_run = 8
output_folder = "/home/hbeckerbrum/NIDS_project/suricata_eval/scripts/../results/scenario_with_big_elephants///1000_mice/16_cores/flow_sample/loop_1/"

pktgen.pcap(port, "on");
pktgen.set(port, "rate", 0.5) --50
pktgen.set(port, "count", 471237)
pktgen.delay(1000);

pktgen.page("main")

pktgen.start(port);
pktgen.sleep(time_to_run);
pktgen.stop(port);

pktgen.delay(1000); --Important delay

local stats = pktgen.portStats(port)
local file = io.open(output_folder.."2013-12-17_capture1_ctu_7.txt", "w")
if file then
    file:write("Lua Version      : " .. pktgen.info.Lua_Version .. "\n")
    file:write("Pktgen Version   : " .. pktgen.info.Pktgen_Version .. "\n")
    file:write("Port Count       : " .. pktgen.portCount() .. "\n")
    file:write("Port Statistics  : \n")
    local function printStats(t, indent)
        indent = indent or "  "
        for k, v in pairs(t) do
            if type(v) == "table" then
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
