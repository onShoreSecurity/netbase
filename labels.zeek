@load ./main
@load base/frameworks/cluster
@load base/frameworks/input

module Netbase;

export {
    # Input framework record describing one CIDR label row.
    type CidrLabelLine: record {
        cidr: subnet;
        ## Comma-separated list of labels to apply to the subnet.
        labels: string;
    };

    redef record Netbase::observation += {
        ## Static/dynamic labels associated with the device (e.g. role:dc, site:hq, os:win)
        ip_labels: set[string] &optional &log;
        ## Labels associated with the connections the device participated in.
        ## Reserved as an extension point for dynamic, per-connection labeling.
        flow_labels: set[string] &optional &log;
    };

    ## Static label assignments by subnet. Configure inline via redef, e.g.:
    ##   redef Netbase::cidr_labels += {
    ##       [10.1.0.0/16] = set("site:hq", "role:workstation"),
    ##   };
    global cidr_labels: table[subnet] of set[string] = table() &redef;

    ## Optional path to a TSV file of CIDR label assignments. When set, the file is
    ## (re)read live via the Input framework on each node that loads this script.
    ## Format (tab-separated, with a Zeek logging header line):
    ##   #fields	cidr	labels
    ##   10.1.0.0/16	site:hq,role:workstation
    const cidr_labels_file = "" &redef;

    ## Returns the union of all static labels that apply to the given IP.
    global labels_for: function(ip: addr): set[string];
}

# Rows of cidr_labels_file. Kept apart from the labels set via redef, so that a line taken
# out of the file is gone here as well.
global file_cidr_labels: set[subnet, string] = set();

function labels_for(ip: addr): set[string]
    {
    local out: set[string] = set();
    for ( net in cidr_labels )
        {
        if ( ip in net )
            {
            for ( l in cidr_labels[net] )
                add out[l];
            }
        }

    for ( [cidr, row] in file_cidr_labels )
        {
        if ( ip in cidr )
            {
            local parts = split_string(row, /,/);
            for ( i in parts )
                {
                if ( strip(parts[i]) != "" )
                    add out[strip(parts[i])];
                }
            }
        }

    return out;
    }

# Initialize the sets when an observation record is created.
hook Netbase::customize_obs(ip: addr, obs: table[addr] of observation)
    {
    obs[ip]$ip_labels = set();
    obs[ip]$flow_labels = set();
    }

# Apply static labels as the observation is logged so every row carries the device's
# role/site/etc. This is what enables peer-group comparison later. The first observations
# are created before Zeek has read cidr_labels_file.
event Netbase::log_observation(obs: observation)
    {
    for ( l in labels_for(obs$address) )
        add obs$ip_labels[l];
    }

event zeek_init()
    {
    if ( cidr_labels_file != "" )
        {
        Input::add_table([$source=cidr_labels_file,
                          $reader=Input::READER_ASCII,
                          $mode=Input::REREAD,
                          $name="netbase_cidr_labels",
                          $idx=CidrLabelLine,
                          $destination=file_cidr_labels]);
        }
    }
