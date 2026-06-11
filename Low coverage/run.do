vcs -full64 -sverilog \
-cm line+cond+fsm+branch+tgl \
-cm_dir ./coverage_db.vdb \
design.sv testbench.sv \
-o simv_cov

./simv_cov -cm line+cond+fsm+branch+tgl -cm_dir ./coverage_db.vdb -cm_name run1      

urg -dir ./coverage_db.vdb -format both -report ./coverage_report

