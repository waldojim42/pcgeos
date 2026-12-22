##############################################################################
#
# Copyright (c) 2026
#
# PROJECT:      Preferences
# MODULE:       PrefNet
# FILE:         prefnet.gp
#
# Parameters file for prefnet.lib
#
##############################################################################

name prefnet.lib
longname "Network Module"

tokenchars "PREF"
tokenid 0

type library, single, c-api

library geos
library ui
library config
library ansic

resource BASEINTERFACE object read-only shared discardable
resource MONIKERRESOURCE lmem read-only shared

export PREFGETOPTRBOX
export PREFGETMODULEINFO

export PrefNetDialogClass
